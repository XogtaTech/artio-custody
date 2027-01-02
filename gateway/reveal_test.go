package gateway_test

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/gateway"
	"github.com/xogtatech/artio-custody/gateway/reveal"
)

var issuerKey = func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048) // nosemgrep: go.lang.security.audit.crypto.use_of_weak_rsa_key.use-of-weak-rsa-key -- test-only issuer key that signs fixture tokens
	if err != nil {
		panic(err)
	}
	return k
}()

const revealIssuer = "https://orchestra.test/identity"

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func identityToken(t *testing.T, sub string) string {
	t.Helper()
	return identityTokenForRun(t, sub, "run-42")
}

func identityTokenForRun(t *testing.T, sub, run string) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "k1"})
	c, _ := json.Marshal(map[string]any{
		"iss": revealIssuer, "aud": "artio-custody", "sub": sub,
		"exp": time.Now().Add(5 * time.Minute).Unix(), "run_id": run,
	})
	in := b64u(h) + "." + b64u(c)
	d := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, issuerKey, crypto.SHA256, d[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64u(sig)
}

func revealGrant(maxPerRequest int) map[string]any {
	return map[string]any{
		"id": "chargebacks", "principal": "payments/recon",
		"purposes": []string{"chargeback"}, "columns": []string{"raw.card_txn.card_number"},
		"classes": []string{"pci"}, "max_rows_per_request": maxPerRequest, "max_rows": 10000,
		"rate_per_second": 100000, "cde_attested": true,
		"not_after": time.Now().Add(time.Hour).Format(time.RFC3339),
	}
}

func revealPolicy(t *testing.T, maxPerRequest int) *reveal.Policy {
	t.Helper()
	return revealPolicyWith(t, nil, revealGrant(maxPerRequest))
}

// revealPolicyWith writes a policy with extra top-level fields (bulk_above)
// and the given grants.
func revealPolicyWith(t *testing.T, extra map[string]any, grants ...map[string]any) *reveal.Policy {
	t.Helper()
	dir := t.TempDir()
	jwks, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": "k1", "n": b64u(issuerKey.N.Bytes()),
		"e": b64u(big.NewInt(int64(issuerKey.E)).Bytes()),
	}}})
	os.WriteFile(filepath.Join(dir, "jwks.json"), jwks, 0o644)
	doc := map[string]any{
		"issuers": []map[string]string{{"issuer": revealIssuer, "jwks_file": "jwks.json"}},
		"grants":  grants,
	}
	for k, v := range extra {
		doc[k] = v
	}
	pol, _ := json.Marshal(doc)
	path := filepath.Join(dir, "policy.json")
	os.WriteFile(path, pol, 0o600)
	p, err := reveal.Load(path, reveal.Options{Audience: "artio-custody", RequireCDE: true, RequireRate: true})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeVault is vaultsvc's /v1/fetch over a fixed mapping.
type fakeVault struct {
	mu      sync.Mutex
	cards   map[string]string
	batches []int
	srv     *httptest.Server
	// state serves /v1/reveal/state/*, as vaultsvc does from its database.
	state *reveal.MemoryState
}

func newFakeVault(t *testing.T) *fakeVault { return newFakeVaultWith(t, nil) }

// newFakeVaultWith also serves /v1/export with the given handler.
func newFakeVaultWith(t *testing.T, export http.HandlerFunc) *fakeVault {
	f := &fakeVault{cards: map[string]string{}, state: reveal.NewMemoryState()}
	for i := 1; i <= 50; i++ {
		f.cards[fmt.Sprintf("%016x", i)] = fmt.Sprintf("41111111111%05d", i)
	}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if export != nil && r.URL.Path == "/v1/export" {
			export(w, r)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/reveal/state/") {
			f.serveRevealState(t, w, r)
			return
		}
		if r.URL.Path != "/v1/fetch" || r.Header.Get("Authorization") != "Bearer "+vaultCred {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var req struct {
			Tokens []string `json:"tokens"`
		}
		json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.batches = append(f.batches, len(req.Tokens))
		f.mu.Unlock()
		type entry struct {
			Token string `json:"token"`
			PAN   string `json:"pan"`
		}
		out := struct {
			Entries []entry  `json:"entries"`
			Missing []string `json:"missing,omitempty"`
		}{Entries: []entry{}}
		for _, tok := range req.Tokens {
			if pan, ok := f.cards[tok]; ok {
				out.Entries = append(out.Entries, entry{tok, pan})
			} else {
				out.Missing = append(out.Missing, tok)
			}
		}
		w.Header().Set("Content-Type", "application/json")
		if len(out.Missing) > 0 {
			w.WriteHeader(http.StatusUnprocessableEntity)
		}
		json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

// serveRevealState answers the gateway's reveal state calls the way vaultsvc
// does: the same request fields, decoded as strictly, the same answer.
func (f *fakeVault) serveRevealState(t *testing.T, w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+vaultCred {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	var req struct {
		Grant          string    `json:"grant"`
		Rows           int64     `json:"rows"`
		Max            int64     `json:"max"`
		WindowUS       int64     `json:"window_us"`
		Export         bool      `json:"export"`
		ClearMax       int64     `json:"clear_max"`
		ExportApproved bool      `json:"export_approved"`
		ExportMax      int64     `json:"export_max"`
		MaxFailed      int64     `json:"max_failed"`
		Rate           float64   `json:"rate"`
		Burst          float64   `json:"burst"`
		Run            string    `json:"run"`
		RunExpires     time.Time `json:"run_expires"`
		BulkAbove      int64     `json:"bulk_above"`
		Slot           int64     `json:"slot"`
		SlotLen        int64     `json:"slot_len"`
		Failed         int64     `json:"failed"`
		Now            time.Time `json:"now"`
		Repeat         string    `json:"repeat"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.Grant == "" || req.WindowUS <= 0 || req.Now.IsZero() {
		t.Errorf("reveal state request %s: %v", r.URL.Path, err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	win := time.Duration(req.WindowUS) * time.Microsecond
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/v1/reveal/state/used":
		n, _ := f.state.Used(r.Context(), req.Grant, win, req.Now)
		json.NewEncoder(w).Encode(map[string]any{"used": n})
		return
	case "/v1/reveal/state/refund":
		err := f.state.Refund(r.Context(), reveal.Refund{
			Grant: req.Grant, Window: win, Slot: req.Slot, SlotLen: req.SlotLen, Rows: req.Rows, Export: req.Export,
			Run: req.Run, Failed: req.Failed, Now: req.Now, Repeat: req.Repeat,
		})
		if err != nil {
			t.Errorf("refund: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"refunded": true})
		return
	}
	out, err := f.state.Charge(r.Context(), reveal.Charge{
		Grant: req.Grant, Rows: req.Rows, Max: req.Max, Window: win, Export: req.Export,
		ClearMax: req.ClearMax, ExportApproved: req.ExportApproved, ExportMax: req.ExportMax,
		MaxFailed: req.MaxFailed, Rate: req.Rate, Burst: req.Burst,
		Run: req.Run, RunExpires: req.RunExpires, BulkAbove: req.BulkAbove, Now: req.Now, Repeat: req.Repeat,
	})
	if err != nil {
		t.Errorf("charge: %v", err)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"refused": out.Refused, "retry_after_us": out.RetryAfter.Microseconds(), "slot": out.Slot, "slot_len": out.SlotLen, "repeat": out.Repeat})
}

type revealSetup struct {
	srv    *httptest.Server
	vault  *fakeVault
	audit  *bytes.Buffer
	mu     *sync.Mutex
	policy *reveal.Policy
}

func newRevealGateway(t *testing.T, perRequest, upstreamBatch int) revealSetup {
	t.Helper()
	return newRevealGatewayWith(t, revealPolicy(t, perRequest), upstreamBatch, nil)
}

// newRevealGatewayWith serves the policy; a non-nil export handler stands in
// for vaultsvc's /v1/export, everything else is the fake fetch.
func newRevealGatewayWith(t *testing.T, pol *reveal.Policy, upstreamBatch int, export http.HandlerFunc) revealSetup {
	t.Helper()
	u := newUpstreams(t)
	v := newFakeVaultWith(t, export)
	auth, err := gateway.NewStaticAuthenticator(fullPrincipals())
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	mu := &sync.Mutex{}
	log := slog.New(slog.NewJSONHandler(lockedWriter{mu, &buf}, nil))
	gw, err := gateway.New(gateway.Config{
		AllowLoopbackHTTP: true, // httptest upstreams are http on 127.0.0.1
		TokenizeUpstream:  u.tokenizeSrv.URL, VaultUpstream: v.srv.URL,
		VaultCredential: vaultCred, Logger: log,
		Reveal: pol, RevealUpstreamBatch: upstreamBatch,
	}, auth, gateway.NewSlogAuditor(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gw.Routes())
	t.Cleanup(srv.Close)
	return revealSetup{srv: srv, vault: v, audit: &buf, mu: mu, policy: pol}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  io.Writer
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (s revealSetup) auditLines(t *testing.T) []map[string]any {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(s.audit.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil && m["msg"] == "reveal" {
			out = append(out, m)
		}
	}
	return out
}

func revealBody(tokens ...string) map[string]any {
	return map[string]any{
		"purpose": "chargeback", "column": "raw.card_txn.card_number", "class": "pci",
		"query_id": "q-1", "tokens": tokens,
	}
}

func tok(i int) string { return fmt.Sprintf("%016x", i) }

func TestRevealAnswersPositionallyAndAudits(t *testing.T) {
	s := newRevealGateway(t, 100, 3)
	// Duplicates and upper case: the answer is positional, the vault is asked
	// once per distinct token, in batches no larger than the upstream batch.
	tokens := []string{tok(1), tok(2), strings.ToUpper(tok(10)), tok(1), tok(3), tok(4), tok(5)}
	status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", identityToken(t, "payments/recon"), revealBody(tokens...))
	if status != http.StatusOK {
		t.Fatalf("status %d %v", status, out)
	}
	vals := out["values"].([]any)
	want := []string{"4111111111100001", "4111111111100002", "4111111111100010", "4111111111100001",
		"4111111111100003", "4111111111100004", "4111111111100005"}
	for i, w := range want {
		if vals[i] != w {
			t.Fatalf("value %d = %v, want %s", i, vals[i], w)
		}
	}
	total := 0
	for _, b := range s.vault.batches {
		if b > 3 {
			t.Errorf("upstream batch of %d exceeds 3", b)
		}
		total += b
	}
	if total != 6 {
		t.Errorf("vault asked for %d tokens, want 6 distinct", total)
	}
	lines := s.auditLines(t)
	if len(lines) != 1 {
		t.Fatalf("%d reveal lines", len(lines))
	}
	l := lines[0]
	for k, v := range map[string]any{
		"op": "detokenize", "outcome": "allowed", "principal": "payments/recon", "purpose": "chargeback",
		"column": "raw.card_txn.card_number", "class": "pci", "grant": "chargebacks",
		"run_id": "run-42", "query_id": "q-1", "requested": 7.0, "distinct": 6.0, "returned": 7.0,
	} {
		if l[k] != v {
			t.Errorf("audit %s = %v, want %v", k, l[k], v)
		}
	}
	s.mu.Lock()
	raw := s.audit.String()
	s.mu.Unlock()
	if strings.Contains(raw, "41111111111") || strings.Contains(raw, tok(1)) {
		t.Error("the audit stream carries a card number or a token")
	}
}

func TestRevealRefusalsAreAuditedAndNotForwarded(t *testing.T) {
	s := newRevealGateway(t, 5, 1000)
	cases := []struct {
		name   string
		cred   string
		body   map[string]any
		status int
		reason string
	}{
		{"no identity", "", revealBody(tok(1)), 401, "identity"},
		{"static credential is not an identity", "detokenize-credential-cccccc", revealBody(tok(1)), 401, "identity"},
		{"no grant", identityToken(t, "marketing/campaigns"), revealBody(tok(1)), 403, "no-grant"},
		{"wrong purpose", identityToken(t, "payments/recon"), func() map[string]any {
			b := revealBody(tok(1))
			b["purpose"] = "marketing"
			return b
		}(), 403, "purpose"},
		{"over the request limit", identityToken(t, "payments/recon"),
			revealBody(tok(1), tok(2), tok(3), tok(4), tok(5), tok(6)), 403, "request-limit"},
		{"not a token", identityToken(t, "payments/recon"), revealBody("4111-1111-1111-1"), 400, "malformed"},
	}
	for _, c := range cases {
		status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", c.cred, c.body)
		if status != c.status || out["reason"] != c.reason {
			t.Errorf("%s: %d %v, want %d %s", c.name, status, out, c.status, c.reason)
		}
	}
	if len(s.vault.batches) != 0 {
		t.Errorf("refused requests reached the vault: %v", s.vault.batches)
	}
	lines := s.auditLines(t)
	if len(lines) != len(cases) {
		t.Fatalf("%d audit lines for %d refusals", len(lines), len(cases))
	}
	for _, l := range lines {
		if l["outcome"] != "refused" {
			t.Errorf("audit outcome %v", l["outcome"])
		}
	}
}

func TestRevealFailsClosed(t *testing.T) {
	s := newRevealGateway(t, 100, 1000)
	// A token the vault does not hold: no partial answer.
	status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", identityToken(t, "payments/recon"),
		revealBody(tok(1), tok(999)))
	if status != http.StatusUnprocessableEntity || out["values"] != nil {
		t.Fatalf("missing token: %d %v", status, out)
	}
	// The vault gone: the grant's counters cannot be charged, so 503 and
	// nothing returned.
	s.vault.srv.Close()
	status, out, _ = post(t, s.srv, "/v1/reveal/detokenize", identityToken(t, "payments/recon"), revealBody(tok(1)))
	if status != http.StatusServiceUnavailable || out["reason"] != "state" || out["values"] != nil {
		t.Fatalf("vault down: %d %v", status, out)
	}
	lines := s.auditLines(t)
	if len(lines) != 2 || lines[0]["outcome"] != "failed" || lines[1]["outcome"] != "failed" {
		t.Fatalf("audit %v", lines)
	}
}

func TestRevealIsNotRoutedWithoutAPolicy(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, fullPrincipals())
	status, _, _ := post(t, srv, "/v1/reveal/detokenize", identityToken(t, "payments/recon"), revealBody(tok(1)))
	if status != http.StatusNotFound && status != http.StatusMethodNotAllowed {
		t.Fatalf("status %d without a reveal policy", status)
	}
}

// Two gateway replicas over one vaultsvc share the grant's counters: the
// volume ceiling and a run's bulk_above are one ceiling, not one per replica,
// and a gateway restarted mid-window resumes the count.
func TestRevealCountersAreSharedAcrossGateways(t *testing.T) {
	v := newFakeVault(t)
	g := revealGrant(100)
	g["max_rows"] = 6
	gateway := func() *httptest.Server {
		auth, err := gateway.NewStaticAuthenticator(fullPrincipals())
		if err != nil {
			t.Fatal(err)
		}
		u := newUpstreams(t)
		gw, err := gateway.New(gateway.Config{
			AllowLoopbackHTTP: true, // httptest upstreams are http on 127.0.0.1
			TokenizeUpstream:  u.tokenizeSrv.URL, VaultUpstream: v.srv.URL, VaultCredential: vaultCred,
			Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Reveal: revealPolicyWith(t, map[string]any{"bulk_above": 4}, g),
		}, auth, gateway.NewSlogAuditor(slog.New(slog.NewTextHandler(io.Discard, nil))))
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(gw.Routes())
		t.Cleanup(srv.Close)
		return srv
	}
	a, b := gateway(), gateway()
	runA := identityTokenForRun(t, "payments/recon", "run-a")
	if status, out, _ := post(t, a, "/v1/reveal/detokenize", runA, revealBody(tok(1), tok(2), tok(3))); status != 200 {
		t.Fatalf("a: %d %v", status, out)
	}
	// run-a is at 3 of 4 on every replica.
	if status, out, _ := post(t, b, "/v1/reveal/detokenize", runA, revealBody(tok(4), tok(5))); status != 403 || out["reason"] != "bulk" {
		t.Fatalf("b, bulk_above across replicas: %d %v", status, out)
	}
	// A third replica, started after the first charge, sees it: the grant
	// has revealed 3 of its 4 in the clear.
	c := gateway()
	runB := identityTokenForRun(t, "payments/recon", "run-b")
	if status, out, _ := post(t, c, "/v1/reveal/detokenize", runB, revealBody(tok(1), tok(2))); status != 403 || out["reason"] != "bulk" {
		t.Fatalf("c, the grant's bulk_above across replicas: %d %v", status, out)
	}
	if status, out, _ := post(t, c, "/v1/reveal/detokenize", runB, revealBody(tok(1))); status != 200 {
		t.Fatalf("c: %d %v", status, out)
	}
	// 4 of 4 in the clear across three replicas, whatever the run.
	runC := identityTokenForRun(t, "payments/recon", "run-c")
	if status, out, _ := post(t, b, "/v1/reveal/detokenize", runC, revealBody(tok(9))); status != 403 || out["reason"] != "bulk" {
		t.Fatalf("b, the grant's bulk_above spent elsewhere: %d %v", status, out)
	}
}
