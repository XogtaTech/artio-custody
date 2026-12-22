package gateway_test

import (
	"encoding/json"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/gateway/reveal"
)

// The reveal policy's ceilings hold in aggregate, per grant, over the
// grant's window: bulk_above across runs, the export approval threshold
// across exports, a sliding volume window, and failed reveals refunded but
// bounded. vaultsvc keeps the counters in its database (see
// vaultsvc/revealstate for the same tests against Postgres); the fake vault
// here serves them from reveal.MemoryState, which has the same semantics.

type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *testClock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

// revealPolicyAt is revealPolicyWith on a clock.
func revealPolicyAt(t *testing.T, now func() time.Time, extra map[string]any, grants ...map[string]any) *reveal.Policy {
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
	p, err := reveal.Load(path, reveal.Options{Audience: "artio-custody", RequireCDE: true, RequireRate: true, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// bulk_above is the most a grant reveals in the clear per window, whatever
// the runs: splitting across runs does not take more card numbers out
// unsealed.
func TestRevealBulkAboveIsPerGrantAcrossRuns(t *testing.T) {
	s := newRevealGatewayWith(t, revealPolicyWith(t, map[string]any{"bulk_above": 5}, revealGrant(100)), 1000, nil)
	runA := identityTokenForRun(t, "payments/recon", "run-a")
	if status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", runA, revealBody(tok(1), tok(2), tok(3), tok(4), tok(5))); status != 200 {
		t.Fatalf("run a: %d %v", status, out)
	}
	runB := identityTokenForRun(t, "payments/recon", "run-b")
	status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", runB, revealBody(tok(6)))
	if status != http.StatusForbidden || out["reason"] != "bulk" {
		t.Fatalf("run b, past the grant's bulk_above: %d %v", status, out)
	}
}

// The export approval threshold is per grant per window: unapproved exports
// at the threshold, repeated, are refused once they add up past it.
func TestRevealExportApprovalIsPerGrant(t *testing.T) {
	s, fe := exportSetup(t) // bulk_above 20; "solo" names no approvers
	solo := identityTokenForRun(t, "payments/solo", "run-1")
	resp := postRaw(t, s.srv.URL+"/v1/reveal/export", solo, exportBody(t, 10))
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("first unapproved export: %d", resp.StatusCode)
	}
	body := exportBody(t, 10)
	body["tokens"] = []string{tok(11), tok(12), tok(13), tok(14), tok(15), tok(16), tok(17), tok(18), tok(19), tok(20)}
	resp = postRaw(t, s.srv.URL+"/v1/reveal/export", identityTokenForRun(t, "payments/solo", "run-2"), body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("second unapproved export, to the threshold: %d", resp.StatusCode)
	}
	calls := fe.calls
	resp = postRaw(t, s.srv.URL+"/v1/reveal/export", identityTokenForRun(t, "payments/solo", "run-3"), exportBody(t, 1))
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || out["reason"] != "approval" {
		t.Fatalf("third unapproved export, past the threshold in aggregate: %d %v", resp.StatusCode, out)
	}
	if fe.calls != calls {
		t.Fatal("a refused export reached the vault")
	}
}

// A reveal that fails after it was authorised (tokens not in the vault)
// reveals nothing and spends nothing; failed values are bounded on their own.
func TestRevealFailuresAreRefundedAndBounded(t *testing.T) {
	g := revealGrant(5)
	g["max_rows"] = 10
	g["max_failed_rows"] = 6
	s := newRevealGatewayWith(t, revealPolicyWith(t, map[string]any{"bulk_above": 100}, g), 1000, nil)
	who := identityToken(t, "payments/recon")
	bogus := revealBody(tok(901), tok(902), tok(903), tok(904), tok(905))
	if status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", who, bogus); status != http.StatusUnprocessableEntity {
		t.Fatalf("missing tokens: %d %v", status, out)
	}
	if status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", who, revealBody(tok(1), tok(2), tok(3), tok(4), tok(5))); status != 200 {
		t.Fatalf("after a failed reveal: %d %v", status, out)
	}
	// The window holds the 5 revealed, not the 5 that failed.
	info, err := s.policy.Check(t.Context(), reveal.Identity{Subject: "payments/recon"},
		reveal.Request{Purpose: "chargeback", Column: "raw.card_txn.card_number", Class: "pci"})
	if err != nil || info.Remaining != 5 {
		t.Fatalf("remaining %+v %v, want 5", info, err)
	}
	// 5 failed of 6: the next failure is answered (it is not known to fail
	// until it does) and takes the count past the bound; then the grant
	// refuses until its window moves.
	if status, _, _ := post(t, s.srv, "/v1/reveal/detokenize", identityTokenForRun(t, "payments/recon", "run-f"), revealBody(tok(906), tok(907))); status != http.StatusUnprocessableEntity {
		t.Fatalf("second failure: %d", status)
	}
	status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", identityTokenForRun(t, "payments/recon", "run-g"), revealBody(tok(1)))
	if status != http.StatusForbidden || out["reason"] != "failures" {
		t.Fatalf("past max_failed_rows: %d %v", status, out)
	}
}

// The volume window slides: values revealed just before a boundary still
// count just after it.
func TestRevealVolumeWindowSlides(t *testing.T) {
	g := revealGrant(4)
	g["max_rows"] = 4
	g["window"] = "2m"
	t0 := time.Now()
	clk := &testClock{t: t0}
	s := newRevealGatewayWith(t, revealPolicyAt(t, clk.now, map[string]any{"bulk_above": 100}, g), 1000, nil)
	// The window is kept on the vault's clock, as vaultsvc keeps it on its
	// database's: the fake vault's runs on the test clock too.
	s.vault.state = reveal.NewMemoryStateOn(clk.now)
	run := 0
	reveal := func(toks ...string) (int, map[string]any) {
		run++
		status, out, _ := post(t, s.srv, "/v1/reveal/detokenize",
			identityTokenForRun(t, "payments/recon", "run-"+string(rune('a'+run))), revealBody(toks...))
		return status, out
	}
	if status, out := reveal(tok(1)); status != 200 {
		t.Fatalf("first: %d %v", status, out)
	}
	clk.set(t0.Add(2*time.Minute - time.Second))
	if status, out := reveal(tok(2), tok(3), tok(4)); status != 200 {
		t.Fatalf("before the boundary: %d %v", status, out)
	}
	clk.set(t0.Add(2*time.Minute + time.Second))
	if status, out := reveal(tok(1), tok(2), tok(3), tok(4)); status != http.StatusForbidden || out["reason"] != "volume" {
		t.Fatalf("just past the boundary: %d %v", status, out)
	}
	clk.set(t0.Add(4*time.Minute + 5*time.Second))
	if status, out := reveal(tok(1), tok(2), tok(3), tok(4)); status != 200 {
		t.Fatalf("a window later: %d %v", status, out)
	}
}

// Caller strings reach the audit stream, so they are bounded.
func TestRevealRefusesOversizedCallerStrings(t *testing.T) {
	s := newRevealGateway(t, 10, 1000)
	who := identityToken(t, "payments/recon")
	big := strings.Repeat("A", 200_000)
	for name, mut := range map[string]func(map[string]any){
		"query_id": func(b map[string]any) { b["query_id"] = big },
		"column":   func(b map[string]any) { b["column"] = big },
		"control":  func(b map[string]any) { b["query_id"] = "q\n{\"msg\":\"reveal\"}" },
	} {
		b := revealBody(tok(1))
		mut(b)
		if status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", who, b); status != 400 || out["reason"] != "malformed" {
			t.Errorf("%s: %d %v", name, status, out)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, line := range strings.Split(s.audit.String(), "\n") {
		if len(line) > 4096 {
			t.Fatalf("an audit line of %d bytes", len(line))
		}
	}
}

// A non-holder learns nothing about tokens: the same refusal whether the
// token is in the vault or not, and the vault is never asked.
func TestRevealNonHolderGetsOneAnswer(t *testing.T) {
	s := newRevealGateway(t, 10, 1000)
	stranger := identityToken(t, "marketing/campaigns")
	var answers []string
	for _, tk := range []string{tok(1), tok(999)} {
		status, out, _ := post(t, s.srv, "/v1/reveal/detokenize", stranger, revealBody(tk))
		answers = append(answers, http.StatusText(status)+" "+out["reason"].(string))
	}
	if answers[0] != "Forbidden no-grant" || answers[1] != answers[0] || len(s.vault.batches) != 0 {
		t.Fatalf("non-holder answers %v, vault asked %d times", answers, len(s.vault.batches))
	}
}
