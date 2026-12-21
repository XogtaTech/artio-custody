package gateway_test

import (
	"bytes"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/gateway/reveal"
)

func checkBody(purpose string) map[string]any {
	return map[string]any{"purpose": purpose, "column": "raw.card_txn.card_number", "class": "pci"}
}

func TestRevealCheckAnswersWithoutCharging(t *testing.T) {
	g := revealGrant(100)
	g["approved_by"] = []string{"alice", "bob", "payments/recon"}
	s := newRevealGatewayWith(t, revealPolicyWith(t, nil, g), 1000, nil)
	who := identityToken(t, "payments/recon")

	for i := 0; i < 50; i++ {
		status, out, _ := post(t, s.srv, "/v1/reveal/check", who, checkBody("chargeback"))
		if status != http.StatusOK {
			t.Fatalf("check %d: %d %v", i, status, out)
		}
		if i > 0 {
			continue
		}
		for k, v := range map[string]any{
			"allowed": true, "grant": "chargebacks", "principal": "payments/recon",
			"purpose": "chargeback", "column": "raw.card_txn.card_number", "class": "pci",
			"max_rows": 10000.0, "max_rows_per_request": 100.0, "remaining": 10000.0, "approvers": 2.0,
		} {
			if out[k] != v {
				t.Errorf("check %s = %v, want %v", k, out[k], v)
			}
		}
		if _, err := time.Parse(time.RFC3339, out["not_after"].(string)); err != nil {
			t.Errorf("not_after %v", out["not_after"])
		}
	}
	if len(s.vault.batches) != 0 {
		t.Fatalf("a check reached the vault")
	}
	// A reveal spends; the next check shows it.
	if status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", who, revealBody(tok(1), tok(2))); status != 200 {
		t.Fatalf("reveal: %d %v", status, out)
	}
	if _, out, _ := post(t, s.srv, "/v1/reveal/check", who, checkBody("chargeback")); out["remaining"] != 9998.0 {
		t.Fatalf("remaining %v", out["remaining"])
	}

	cases := []struct {
		name, cred     string
		body           map[string]any
		status         int
		reason, grantN string
	}{
		{"no identity", "", checkBody("chargeback"), 401, "identity", ""},
		{"no grant", identityToken(t, "marketing/campaigns"), checkBody("chargeback"), 403, "no-grant", ""},
		{"purpose", who, checkBody("marketing"), 403, "purpose", "chargebacks"},
		{"unknown field", who, map[string]any{"purpose": "chargeback", "column": "c", "class": "pci", "tokens": []string{}},
			400, "malformed", ""},
	}
	for _, c := range cases {
		status, out, _ := post(t, s.srv, "/v1/reveal/check", c.cred, c.body)
		if status != c.status || out["reason"] != c.reason || out["allowed"] != nil {
			t.Errorf("%s: %d %v, want %d %s", c.name, status, out, c.status, c.reason)
		}
		if c.status == 403 && out["grant"] != c.grantN {
			t.Errorf("%s: grant %v, want %q", c.name, out["grant"], c.grantN)
		}
	}

	ops := map[string]int{}
	for _, l := range s.auditLines(t) {
		ops[l["op"].(string)+"/"+l["outcome"].(string)]++
	}
	if ops["check/allowed"] != 51 || ops["check/refused"] != 4 || ops["detokenize/allowed"] != 1 {
		t.Fatalf("audit ops %v", ops)
	}
}

func TestRevealBulkAboveIsPerRun(t *testing.T) {
	s := newRevealGatewayWith(t, revealPolicyWith(t, map[string]any{"bulk_above": 5}, revealGrant(100)), 1000, nil)
	runA := identityTokenForRun(t, "payments/recon", "run-a")
	if status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", runA, revealBody(tok(1), tok(2), tok(3))); status != 200 {
		t.Fatalf("first: %d %v", status, out)
	}
	if status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", runA, revealBody(tok(4), tok(4))); status != 200 {
		t.Fatalf("to the threshold (duplicates count): %d %v", status, out)
	}
	before := len(s.vault.batches)
	status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", runA, revealBody(tok(5)))
	if status != http.StatusForbidden || out["reason"] != "bulk" ||
		!strings.Contains(out["error"].(string), "values above 5 per run, or per grant in its 24h0m0s window, leave only through the sealed export (POST /v1/reveal/export)") {
		t.Fatalf("above the threshold: %d %v", status, out)
	}
	if len(s.vault.batches) != before {
		t.Fatal("a bulk refusal reached the vault")
	}
	// Another run does not start again: bulk_above is also the grant's, per
	// window (TestRevealBulkAboveIsPerGrantAcrossRuns).
	runB := identityTokenForRun(t, "payments/recon", "run-b")
	if status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", runB, revealBody(tok(1))); status != http.StatusForbidden || out["reason"] != "bulk" {
		t.Fatalf("second run: %d %v", status, out)
	}
	lines := s.auditLines(t)
	if l := lines[2]; l["op"] != "detokenize" || l["outcome"] != "refused" || l["reason"] != "bulk" || l["grant"] != "chargebacks" {
		t.Fatalf("bulk audit line %v", l)
	}
}

// fakeExport is vaultsvc's /v1/export: it checks the gateway's credential,
// records what it was asked, and streams a stand-in artifact with trailers.
type fakeExport struct {
	mu        sync.Mutex
	calls     int
	approvals []string
	tokens    int
	ttl       int
	reqID     string
	refuse    int // a status to answer instead of streaming
	missing   int
}

func (f *fakeExport) set(refuse, missing int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refuse, f.missing = refuse, missing
}

func (f *fakeExport) handle(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+vaultCred {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	var req struct {
		Tokens        []string `json:"tokens"`
		RecipientKey  string   `json:"recipient_key"`
		RecipientName string   `json:"recipient_name"`
		Approvals     []string `json:"approvals"`
		TTLSeconds    int      `json:"ttl_seconds"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil || req.RecipientKey == "" || req.RecipientName == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.calls++
	f.approvals, f.tokens, f.ttl = req.Approvals, len(req.Tokens), req.TTLSeconds
	f.reqID = r.Header.Get("X-Request-Id")
	refuse, missing := f.refuse, f.missing
	f.mu.Unlock()
	switch refuse {
	case 0:
	case http.StatusForbidden:
		w.WriteHeader(refuse)
		json.NewEncoder(w).Encode(map[string]string{"error": "export requires additional approval"})
		return
	default:
		w.WriteHeader(refuse)
		json.NewEncoder(w).Encode(map[string]string{"error": "export refused by policy"})
		return
	}
	w.Header().Set("Trailer", "X-Rows, X-Missing-Count")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	// Larger than any one buffer, so it is a stream rather than one write.
	chunk := bytes.Repeat([]byte{0xA5}, 64<<10)
	for i := 0; i < 16; i++ {
		w.Write(chunk) // nosemgrep: go.lang.security.audit.xss.no-direct-write-to-responsewriter.no-direct-write-to-responsewriter -- test-only fake backend streaming an octet-stream body, not HTML
	}
	w.Header().Set("X-Rows", strconv.Itoa(len(req.Tokens)-missing))
	w.Header().Set("X-Missing-Count", strconv.Itoa(missing))
}

// grantRecipient is the key exportSetup's grants name; otherRecipient is
// one they do not.
var grantRecipient, otherRecipient = newRecipient(), newRecipient()

func newRecipient() []byte {
	k, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		panic(err)
	}
	return k.PublicKey().Bytes()
}

func recipientHex(t *testing.T) string {
	t.Helper()
	return hex.EncodeToString(grantRecipient)
}

func exportBody(t *testing.T, n int) map[string]any {
	toks := make([]string, n)
	for i := range toks {
		toks[i] = tok(i + 1)
	}
	return map[string]any{
		"purpose": "chargeback", "column": "raw.card_txn.card_number", "class": "pci",
		"query_id": "settle-1", "tokens": toks, "recipient_key": recipientHex(t),
		"recipient_name": "acquirer-settlement", "ttl_seconds": 3600,
	}
}

func postRaw(t *testing.T, url, cred string, body any) *http.Response {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", url, bytes.NewReader(raw))
	if cred != "" {
		req.Header.Set("Authorization", "Bearer "+cred)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func exportSetup(t *testing.T) (revealSetup, *fakeExport) {
	t.Helper()
	approved := revealGrant(10)
	approved["approved_by"] = []string{"alice", "payments/recon", "bob", "alice"}
	approved["max_rows"] = 50
	approved["recipients"] = []string{reveal.RecipientFingerprint(grantRecipient)}
	solo := revealGrant(10)
	solo["id"] = "solo"
	solo["principal"] = "payments/solo"
	solo["recipients"] = []string{hex.EncodeToString(grantRecipient)}
	fe := &fakeExport{}
	pol := revealPolicyWith(t, map[string]any{"bulk_above": 20}, approved, solo)
	return newRevealGatewayWith(t, pol, 1000, fe.handle), fe
}

func TestRevealExportStreamsUnderTheGrant(t *testing.T) {
	s, fe := exportSetup(t)
	who := identityToken(t, "payments/recon")

	// 30 tokens: above the per-request ceiling (10) and bulk_above (20),
	// which an export does not answer to; within the grant's volume (50).
	resp := postRaw(t, s.srv.URL+"/v1/reveal/export", who, exportBody(t, 30))
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("export: %d %v %s", resp.StatusCode, err, body)
	}
	if len(body) != 16*64<<10 || body[0] != 0xA5 {
		t.Fatalf("artifact of %d bytes", len(body))
	}
	if resp.Header.Get("Content-Type") != "application/octet-stream" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("headers %v", resp.Header)
	}
	if resp.Trailer.Get("X-Rows") != "30" || resp.Trailer.Get("X-Missing-Count") != "0" {
		t.Errorf("trailers %v", resp.Trailer)
	}
	// The approvals are the grant's, distinct and without the principal; the
	// request id joins vaultsvc's line to the gateway's.
	if strings.Join(fe.approvals, ",") != "alice,bob" || fe.tokens != 30 || fe.ttl != 3600 || fe.reqID == "" {
		t.Errorf("vaultsvc was asked approvals=%v tokens=%d ttl=%d request_id=%q", fe.approvals, fe.tokens, fe.ttl, fe.reqID)
	}
	// The grant's volume is charged with the whole export.
	if _, out, _ := post(t, s.srv, "/v1/reveal/check", who, checkBody("chargeback")); out["remaining"] != 20.0 {
		t.Errorf("remaining after export %v", out["remaining"])
	}
	// The next 30 exceed the volume and never reach vaultsvc.
	status, out, _ := post(t, s.srv, "/v1/reveal/export", who, exportBody(t, 30))
	if status != http.StatusForbidden || out["reason"] != "volume" || fe.calls != 1 {
		t.Errorf("over volume: %d %v (vault calls %d)", status, out, fe.calls)
	}

	lines := s.auditLines(t)
	l := lines[0]
	for k, v := range map[string]any{
		"op": "export", "outcome": "allowed", "grant": "chargebacks", "recipient": reveal.RecipientFingerprint(grantRecipient), "recipient_label": "acquirer-settlement",
		"requested": 30.0, "returned": 30.0, "query_id": "settle-1", "run_id": "run-42", "status": 200.0,
	} {
		if l[k] != v {
			t.Errorf("audit %s = %v, want %v", k, l[k], v)
		}
	}
	if l["request_id"] != fe.reqID {
		t.Errorf("audit request_id %v, vaultsvc saw %v", l["request_id"], fe.reqID)
	}
	if lines[2]["op"] != "export" || lines[2]["reason"] != "volume" {
		t.Errorf("refusal line %v", lines[2])
	}
	s.mu.Lock()
	raw := s.audit.String()
	s.mu.Unlock()
	if strings.Contains(raw, tok(1)) {
		t.Error("the audit stream carries a token")
	}
}

func TestRevealExportRefusals(t *testing.T) {
	s, fe := exportSetup(t)
	who := identityToken(t, "payments/recon")

	// A grant with no approvers cannot export above bulk_above: refused at
	// the gateway, nothing asked of vaultsvc, nothing charged.
	status, out, _ := post(t, s.srv, "/v1/reveal/export", identityToken(t, "payments/solo"), exportBody(t, 21))
	if status != http.StatusForbidden || out["reason"] != "approval" || out["grant"] != "solo" || fe.calls != 0 {
		t.Fatalf("unapproved grant: %d %v (vault calls %d)", status, out, fe.calls)
	}

	// An export sealed to a key the grant does not name is refused at the
	// gateway: nothing asked of vaultsvc, nothing charged.
	other := exportBody(t, 5)
	other["recipient_key"] = hex.EncodeToString(otherRecipient)
	status, out, _ = post(t, s.srv, "/v1/reveal/export", who, other)
	if status != http.StatusForbidden || out["reason"] != "recipient" || out["grant"] != "chargebacks" || fe.calls != 0 {
		t.Fatalf("unbound recipient: %d %v (vault calls %d)", status, out, fe.calls)
	}
	if info, err := s.policy.Check(t.Context(), reveal.Identity{Subject: "payments/recon"},
		reveal.Request{Purpose: "chargeback", Column: "raw.card_txn.card_number", Class: "pci"}); err != nil || info.Remaining != 50 {
		t.Fatalf("a refused export was charged: %v %v", info, err)
	}

	// vaultsvc's own approval refusal is the caller's 403 approval.
	fe.set(http.StatusForbidden, 0)
	status, out, _ = post(t, s.srv, "/v1/reveal/export", who, exportBody(t, 5))
	if status != http.StatusForbidden || out["reason"] != "approval" ||
		out["error"] != "export requires two approvers on the grant above 10000 rows" {
		t.Fatalf("vault approval: %d %v", status, out)
	}
	fe.set(http.StatusBadRequest, 0)
	if status, out, _ = post(t, s.srv, "/v1/reveal/export", who, exportBody(t, 5)); status != 400 || out["reason"] != "malformed" {
		t.Fatalf("vault 400: %d %v", status, out)
	}
	fe.set(http.StatusInternalServerError, 0)
	if status, out, _ = post(t, s.srv, "/v1/reveal/export", who, exportBody(t, 5)); status != 502 || out["reason"] != "upstream" {
		t.Fatalf("vault 500: %d %v", status, out)
	}
	fe.set(0, 0)

	// The caller's mistakes are refused before anything is charged.
	bad := func(f func(b map[string]any)) map[string]any {
		b := exportBody(t, 2)
		f(b)
		return b
	}
	calls := fe.calls
	for name, b := range map[string]map[string]any{
		"classical key":  bad(func(b map[string]any) { b["recipient_key"] = strings.Repeat("ab", 32) }),
		"not hex":        bad(func(b map[string]any) { b["recipient_key"] = "zz" }),
		"no recipient":   bad(func(b map[string]any) { delete(b, "recipient_name") }),
		"not a token":    bad(func(b map[string]any) { b["tokens"] = []string{"4111-1111-1111-1"} }),
		"no tokens":      bad(func(b map[string]any) { b["tokens"] = []string{} }),
		"approvals sent": bad(func(b map[string]any) { b["approvals"] = []string{"mallory", "eve"} }),
	} {
		status, out, _ := post(t, s.srv, "/v1/reveal/export", who, b)
		if status != http.StatusBadRequest || out["reason"] != "malformed" {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}
	if fe.calls != calls {
		t.Error("a malformed export reached vaultsvc")
	}
	if status, _, _ := post(t, s.srv, "/v1/reveal/export", "", exportBody(t, 1)); status != 401 {
		t.Errorf("no identity: %d", status)
	}

	// The vault gone: the grant cannot be charged, so 503.
	s.vault.srv.Close()
	if status, out, _ = post(t, s.srv, "/v1/reveal/export", who, exportBody(t, 1)); status != 503 || out["reason"] != "state" {
		t.Fatalf("vault down: %d %v", status, out)
	}
	for _, l := range s.auditLines(t) {
		if l["op"] != reveal.OpExport || l["outcome"] == "allowed" {
			t.Errorf("audit line %v", l)
		}
	}
}

func TestRevealExportReportsMissingTokens(t *testing.T) {
	s, fe := exportSetup(t)
	fe.set(0, 2)
	resp := postRaw(t, s.srv.URL+"/v1/reveal/export", identityToken(t, "payments/recon"), exportBody(t, 5))
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.Trailer.Get("X-Missing-Count") != "2" || resp.Trailer.Get("X-Rows") != "3" {
		t.Fatalf("%d %v", resp.StatusCode, resp.Trailer)
	}
	l := s.auditLines(t)[0]
	if l["outcome"] != "failed" || l["reason"] != "missing" || l["returned"] != 3.0 {
		t.Fatalf("audit %v", l)
	}
}
