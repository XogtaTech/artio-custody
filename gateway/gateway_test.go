package gateway_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/gateway"
)

const (
	tokenizeCred = "tokenize-upstream-credential"
	vaultCred    = "vault-upstream-credential"
)

// upstreams records what each backend was asked to do, so tests can assert on
// what reached them as well as what came back.
type upstreams struct {
	mu sync.Mutex

	tokenizeCalls []string
	vaultCalls    []string
	tokenizeAuth  []string
	vaultAuth     []string

	// tokenizeDelay simulates the work an assignment does, which is the whole
	// reason the timing floor exists.
	tokenizeDelay time.Duration

	tokenizeSrv *httptest.Server
	vaultSrv    *httptest.Server
}

func newUpstreams(t *testing.T) *upstreams {
	t.Helper()
	u := &upstreams{}

	u.tokenizeSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.tokenizeCalls = append(u.tokenizeCalls, r.URL.Path)
		u.tokenizeAuth = append(u.tokenizeAuth, r.Header.Get("Authorization"))
		delay := u.tokenizeDelay
		u.mu.Unlock()

		if delay > 0 {
			time.Sleep(delay)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]any{"tokens": []string{"a1b2c3d4e5f60718"}})
	}))
	t.Cleanup(u.tokenizeSrv.Close)

	u.vaultSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.vaultCalls = append(u.vaultCalls, r.URL.Path)
		u.vaultAuth = append(u.vaultAuth, r.Header.Get("Authorization"))
		u.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]any{"entries": []any{}})
	}))
	t.Cleanup(u.vaultSrv.Close)

	return u
}

func (u *upstreams) setTokenizeDelay(d time.Duration) {
	u.mu.Lock()
	u.tokenizeDelay = d
	u.mu.Unlock()
}

func (u *upstreams) calls() (tokenize, vault []string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]string(nil), u.tokenizeCalls...), append([]string(nil), u.vaultCalls...)
}

func newGateway(t *testing.T, u *upstreams, floor time.Duration, principals map[string]gateway.Principal) *httptest.Server {
	t.Helper()

	auth, err := gateway.NewStaticAuthenticator(principals)
	if err != nil {
		t.Fatal(err)
	}
	gw, err := gateway.New(gateway.Config{
		AllowLoopbackHTTP:  true, // httptest upstreams are http on 127.0.0.1
		TokenizeUpstream:   u.tokenizeSrv.URL,
		VaultUpstream:      u.vaultSrv.URL,
		TokenizeCredential: tokenizeCred,
		VaultCredential:    vaultCred,
		TokenizeFloor:      floor,
		Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, auth, gateway.NewSlogAuditor(slog.New(slog.NewTextHandler(io.Discard, nil))))
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(gw.Routes())
	t.Cleanup(srv.Close)
	return srv
}

func post(t *testing.T, srv *httptest.Server, path, cred string, body any) (int, map[string]any, time.Duration) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest("POST", srv.URL+path, strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if cred != "" {
		req.Header.Set("Authorization", "Bearer "+cred)
	}

	start := time.Now()
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	elapsed := time.Since(start)

	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, elapsed
}

func fullPrincipals() map[string]gateway.Principal {
	return map[string]gateway.Principal{
		"lookup-only-credential-aaaaaa": {
			Name:          "reporting",
			Capabilities:  []gateway.Capability{gateway.CapLookup},
			MaxRows:       100,
			RatePerSecond: 1000,
			Burst:         1000,
		},
		"tokenize-credential-bbbbbbbbb": {
			Name:          "checkout",
			Capabilities:  []gateway.Capability{gateway.CapLookup, gateway.CapTokenize},
			MaxRows:       100,
			RatePerSecond: 1000,
			Burst:         1000,
		},
		"detokenize-credential-cccccc": {
			Name:          "settlement",
			Capabilities:  []gateway.Capability{gateway.CapDetokenize},
			MaxRows:       10,
			RatePerSecond: 100,
			Burst:         100,
			CDEAttested:   true,
		},
		"attributes-credential-dddddd": {
			Name:          "display-app",
			Capabilities:  []gateway.Capability{gateway.CapAttributes},
			MaxRows:       1000,
			RatePerSecond: 1000,
			Burst:         1000,
		},
	}
}

// ---------------------------------------------------------------------------

// Section 13, in bold, twice: the gateway holds no key material.
//
// This walks the real import graph rather than trusting the source to stay
// that way. A gateway that gained a key would be the single compromise the
// whole architecture is arranged to prevent — it would need k_index and the
// DEK together, yielding the mappings and vault decryption at once.
func TestGatewayHoldsNoKeyMaterial(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "./...").Output()
	if err != nil {
		t.Skipf("go list unavailable: %v", err)
	}

	forbidden := []string{
		"github.com/xogtatech/artio-custody/core/keys",
		"github.com/xogtatech/artio-custody/core/index",
		"github.com/xogtatech/artio-custody/core/gcmsiv",
		"github.com/xogtatech/artio-keyring/core/hygiene",
		"github.com/xogtatech/artio-custody/core/shard",
	}
	deps := string(out)
	for _, pkg := range forbidden {
		for _, line := range strings.Split(deps, "\n") {
			if strings.TrimSpace(line) == pkg {
				t.Errorf("gateway imports %s — it must hold no key material "+
					"and no lookup structure (design section 13)", pkg)
			}
		}
	}
}

// Residual risk 3. The creating endpoint must not reveal, through timing,
// whether a PAN was already known.
func TestTokenizeIsPaddedToAFixedFloor(t *testing.T) {
	u := newUpstreams(t)
	const floor = 120 * time.Millisecond
	srv := newGateway(t, u, floor, fullPrincipals())

	// An existing PAN: the upstream answers immediately.
	u.setTokenizeDelay(0)
	status, _, fast := post(t, srv, "/v1/tokenize", "tokenize-credential-bbbbbbbbb",
		map[string]any{"pans": []string{"4111111111111111"}})
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}

	// A new PAN: micro-batch window plus a synchronous commit.
	u.setTokenizeDelay(60 * time.Millisecond)
	status, _, slow := post(t, srv, "/v1/tokenize", "tokenize-credential-bbbbbbbbb",
		map[string]any{"pans": []string{"4012888888881881"}})
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}

	if fast < floor {
		t.Errorf("fast path returned in %v, below the %v floor", fast, floor)
	}
	if slow < floor {
		t.Errorf("slow path returned in %v, below the %v floor", slow, floor)
	}

	// The observable gap must be a small fraction of the 30x-90x the design
	// warns about, not merely smaller.
	gap := slow - fast
	if gap < 0 {
		gap = -gap
	}
	if gap > floor/2 {
		t.Errorf("timing gap between a known and a new PAN is %v against a %v floor; "+
			"this is still an oracle", gap, floor)
	}
}

// An overrun cannot be padded backwards, so it moves to the next multiple
// rather than leaking the true duration.
func TestPaddingQuantisesOnOverrun(t *testing.T) {
	u := newUpstreams(t)
	const floor = 100 * time.Millisecond
	srv := newGateway(t, u, floor, fullPrincipals())

	u.setTokenizeDelay(140 * time.Millisecond)
	status, _, elapsed := post(t, srv, "/v1/tokenize", "tokenize-credential-bbbbbbbbb",
		map[string]any{"pans": []string{"4111111111111111"}})
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}

	// 140 ms of work against a 100 ms floor releases at 200, not 140.
	if elapsed < 2*floor {
		t.Errorf("released after %v; want at least %v (the next multiple)", elapsed, 2*floor)
	}
	if elapsed > 3*floor {
		t.Errorf("released after %v; want under %v", elapsed, 3*floor)
	}
}

// An error that returns immediately is its own oracle.
func TestErrorsOnTokenizeArePaddedToo(t *testing.T) {
	u := newUpstreams(t)
	const floor = 120 * time.Millisecond
	srv := newGateway(t, u, floor, fullPrincipals())

	// A caller without CapTokenize gets a 403 — which must not arrive faster
	// than a success would.
	status, _, elapsed := post(t, srv, "/v1/tokenize", "lookup-only-credential-aaaaaa",
		map[string]any{"pans": []string{"4111111111111111"}})
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
	if elapsed < floor {
		t.Errorf("a forbidden response returned in %v, below the %v floor", elapsed, floor)
	}
}

// Section 6 gives /lookup full speed deliberately: it cannot create, so there
// is no create-versus-resolve gap to hide.
func TestLookupIsNotPadded(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 200*time.Millisecond, fullPrincipals())

	_, _, elapsed := post(t, srv, "/v1/lookup", "lookup-only-credential-aaaaaa",
		map[string]any{"pans": []string{"4111111111111111"}})
	if elapsed > 100*time.Millisecond {
		t.Errorf("lookup took %v; it should not be padded", elapsed)
	}
}

// A lookup-only caller must not be able to mint.
func TestCapabilitiesAreSeparate(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, fullPrincipals())

	cases := []struct {
		name, cred, path string
		want             int
	}{
		{"lookup-only cannot tokenize", "lookup-only-credential-aaaaaa", "/v1/tokenize", 403},
		{"lookup-only cannot detokenize", "lookup-only-credential-aaaaaa", "/v1/detokenize", 403},
		{"tokenize cannot detokenize", "tokenize-credential-bbbbbbbbb", "/v1/detokenize", 403},
		{"settlement cannot tokenize", "detokenize-credential-cccccc", "/v1/tokenize", 403},
		{"settlement cannot look up", "detokenize-credential-cccccc", "/v1/lookup", 403},
		{"display cannot detokenize", "attributes-credential-dddddd", "/v1/detokenize", 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := map[string]any{"pans": []string{"4111111111111111"}}
			if strings.Contains(tc.path, "detokenize") {
				body = map[string]any{"tokens": []string{"a1b2c3d4e5f60718"}}
			}
			status, _, _ := post(t, srv, tc.path, tc.cred, body)
			if status != tc.want {
				t.Errorf("status = %d, want %d", status, tc.want)
			}
		})
	}
}

// Section 13: an application receiving detokenized data is CDE by definition.
func TestDetokenizeRequiresCDEAttestation(t *testing.T) {
	_, err := gateway.NewStaticAuthenticator(map[string]gateway.Principal{
		"unattested-credential-xxxxxxx": {
			Name:          "reporting",
			Capabilities:  []gateway.Capability{gateway.CapDetokenize},
			RatePerSecond: 10,
		},
	})
	if err == nil {
		t.Error("accepted detokenize without CDE attestation")
	}
}

// Residual risk 4 is mitigated by authz, rate limits and audit and by nothing
// else. An unlimited tokenize grant removes one of the three.
func TestTokenizeRequiresARateLimit(t *testing.T) {
	_, err := gateway.NewStaticAuthenticator(map[string]gateway.Principal{
		"unlimited-credential-yyyyyyy": {
			Name:         "checkout",
			Capabilities: []gateway.Capability{gateway.CapTokenize},
		},
	})
	if err == nil {
		t.Error("accepted a tokenize grant with no rate limit")
	}
}

// The dictionary-oracle risk scales with volume, so the limit charges per PAN
// rather than per request — otherwise batching multiplies the budget.
func TestRateLimitChargesPerPAN(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, map[string]gateway.Principal{
		"narrow-credential-zzzzzzzzzz": {
			Name:          "checkout",
			Capabilities:  []gateway.Capability{gateway.CapTokenize},
			MaxRows:       100,
			RatePerSecond: 1,
			Burst:         10,
		},
	})

	// A batch of 10 empties the bucket in one request.
	pans := make([]string, 10)
	for i := range pans {
		pans[i] = "4111111111111111"
	}
	status, _, _ := post(t, srv, "/v1/tokenize", "narrow-credential-zzzzzzzzzz",
		map[string]any{"pans": pans})
	if status != http.StatusOK {
		t.Fatalf("first batch = %d, want 200", status)
	}

	// The next one has nothing left to spend.
	status, _, _ = post(t, srv, "/v1/tokenize", "narrow-credential-zzzzzzzzzz",
		map[string]any{"pans": []string{"4111111111111111"}})
	if status != http.StatusTooManyRequests {
		t.Errorf("second request = %d, want 429", status)
	}
}

// Residual risk 5 is a compromised legitimate caller pulling live PANs through
// detokenize. The row ceiling bounds one request; the rate bounds how many. An
// internal pentest found this endpoint reached the vault with no rate charge,
// so this pins it: the second call over budget must be refused.
func TestDetokenizeIsRateLimited(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, map[string]gateway.Principal{
		"detok-narrow-credential-eeeeee": {
			Name:          "settlement",
			Capabilities:  []gateway.Capability{gateway.CapDetokenize},
			MaxRows:       10,
			RatePerSecond: 1,
			Burst:         10,
			CDEAttested:   true,
		},
	})

	toks := make([]string, 10)
	for i := range toks {
		toks[i] = "a1b2c3d4e5f60718"
	}
	if status, _, _ := post(t, srv, "/v1/detokenize", "detok-narrow-credential-eeeeee",
		map[string]any{"tokens": toks}); status != http.StatusOK {
		t.Fatalf("first batch of 10 = %d, want 200", status)
	}
	// The bucket is empty; the next token has nothing to spend.
	if status, _, _ := post(t, srv, "/v1/detokenize", "detok-narrow-credential-eeeeee",
		map[string]any{"tokens": []string{"a1b2c3d4e5f60718"}}); status != http.StatusTooManyRequests {
		t.Errorf("detokenize over budget = %d, want 429 — the rate must be charged per token", status)
	}
}

// Attributes leak less than a full PAN but are still worth harvesting in bulk,
// and the principal carries a rate. It must be enforced.
func TestAttributesIsRateLimited(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, map[string]gateway.Principal{
		"attr-narrow-credential-ffffff": {
			Name:          "display-app",
			Capabilities:  []gateway.Capability{gateway.CapAttributes},
			MaxRows:       10,
			RatePerSecond: 1,
			Burst:         10,
		},
	})

	toks := make([]string, 10)
	for i := range toks {
		toks[i] = "a1b2c3d4e5f60718"
	}
	if status, _, _ := post(t, srv, "/v1/attributes", "attr-narrow-credential-ffffff",
		map[string]any{"tokens": toks}); status != http.StatusOK {
		t.Fatalf("first batch of 10 = %d, want 200", status)
	}
	if status, _, _ := post(t, srv, "/v1/attributes", "attr-narrow-credential-ffffff",
		map[string]any{"tokens": []string{"a1b2c3d4e5f60718"}}); status != http.StatusTooManyRequests {
		t.Errorf("attributes over budget = %d, want 429", status)
	}
}

// An unlimited detokenize grant leaves only the per-request row ceiling, which
// does not bound the rate of requests. Refuse it at startup, as we do tokenize.
func TestDetokenizeRequiresARateLimit(t *testing.T) {
	_, err := gateway.NewStaticAuthenticator(map[string]gateway.Principal{
		"unlimited-detok-credential-ggg": {
			Name:         "settlement",
			Capabilities: []gateway.Capability{gateway.CapDetokenize},
			CDEAttested:  true,
			// no RatePerSecond
		},
	})
	if err == nil {
		t.Error("accepted a detokenize grant with no rate limit")
	}
}

func TestRateLimitIsPerPrincipal(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, map[string]gateway.Principal{
		"first-credential-aaaaaaaaaaa": {
			Name: "first", Capabilities: []gateway.Capability{gateway.CapTokenize},
			MaxRows: 10, RatePerSecond: 1, Burst: 2,
		},
		"second-credential-bbbbbbbbbb": {
			Name: "second", Capabilities: []gateway.Capability{gateway.CapTokenize},
			MaxRows: 10, RatePerSecond: 1, Burst: 2,
		},
	})

	body := map[string]any{"pans": []string{"4111111111111111", "4012888888881881"}}
	if status, _, _ := post(t, srv, "/v1/tokenize", "first-credential-aaaaaaaaaaa", body); status != 200 {
		t.Fatalf("first principal = %d, want 200", status)
	}
	if status, _, _ := post(t, srv, "/v1/tokenize", "first-credential-aaaaaaaaaaa", body); status != 429 {
		t.Fatalf("first principal, second call = %d, want 429", status)
	}
	// Exhausting one caller must not affect another.
	if status, _, _ := post(t, srv, "/v1/tokenize", "second-credential-bbbbbbbbbb", body); status != 200 {
		t.Errorf("second principal = %d, want 200 — limits must be per caller", status)
	}
}

func TestRowCeilingIsEnforced(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, fullPrincipals())

	tokens := make([]string, 20)
	for i := range tokens {
		tokens[i] = "a1b2c3d4e5f60718"
	}
	status, _, _ := post(t, srv, "/v1/detokenize", "detokenize-credential-cccccc",
		map[string]any{"tokens": tokens})
	if status != http.StatusForbidden {
		t.Errorf("20 rows against a ceiling of 10 = %d, want 403", status)
	}

	status, _, _ = post(t, srv, "/v1/detokenize", "detokenize-credential-cccccc",
		map[string]any{"tokens": tokens[:10]})
	if status != http.StatusOK {
		t.Errorf("10 rows against a ceiling of 10 = %d, want 200", status)
	}
}

// BIN is a separate grant from last four.
func TestBINRequiresItsOwnCapability(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, fullPrincipals())

	status, _, _ := post(t, srv, "/v1/attributes", "attributes-credential-dddddd",
		map[string]any{"tokens": []string{"a1b2c3d4e5f60718"}, "include_bin": true})
	if status != http.StatusForbidden {
		t.Errorf("BIN without the capability = %d, want 403", status)
	}

	status, _, _ = post(t, srv, "/v1/attributes", "attributes-credential-dddddd",
		map[string]any{"tokens": []string{"a1b2c3d4e5f60718"}})
	if status != http.StatusOK {
		t.Errorf("last four without BIN = %d, want 200", status)
	}
}

// Requests must reach the correct backend, and each with that backend's own
// credential. The gateway consolidates at the network layer; the services stay
// separate.
func TestRoutingAndUpstreamCredentials(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, fullPrincipals())

	post(t, srv, "/v1/lookup", "lookup-only-credential-aaaaaa",
		map[string]any{"pans": []string{"4111111111111111"}})
	post(t, srv, "/v1/detokenize", "detokenize-credential-cccccc",
		map[string]any{"tokens": []string{"a1b2c3d4e5f60718"}})
	post(t, srv, "/v1/attributes", "attributes-credential-dddddd",
		map[string]any{"tokens": []string{"a1b2c3d4e5f60718"}})

	tokenize, vault := u.calls()
	if len(tokenize) != 1 || tokenize[0] != "/v1/lookup" {
		t.Errorf("tokenize service saw %v, want one /v1/lookup", tokenize)
	}
	if len(vault) != 2 || vault[0] != "/v1/fetch" || vault[1] != "/v1/attributes" {
		t.Errorf("vault service saw %v, want /v1/fetch then /v1/attributes", vault)
	}

	u.mu.Lock()
	defer u.mu.Unlock()
	if u.tokenizeAuth[0] != "Bearer "+tokenizeCred {
		t.Errorf("tokenize upstream got %q", u.tokenizeAuth[0])
	}
	for _, got := range u.vaultAuth {
		if got != "Bearer "+vaultCred {
			t.Errorf("vault upstream got %q", got)
		}
	}
}

func TestUnauthenticatedIsRejected(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, fullPrincipals())

	for _, cred := range []string{"", "wrong", "lookup-only-credential-aaaaa"} {
		status, _, _ := post(t, srv, "/v1/lookup", cred,
			map[string]any{"pans": []string{"4111111111111111"}})
		if status != http.StatusUnauthorized {
			t.Errorf("credential %q = %d, want 401", cred, status)
		}
	}

	// Nothing reached a backend.
	if tokenize, vault := u.calls(); len(tokenize) != 0 || len(vault) != 0 {
		t.Errorf("unauthenticated requests reached upstreams: %v %v", tokenize, vault)
	}
}

// A credential short enough to guess is a configuration error.
func TestShortCredentialsAreRejected(t *testing.T) {
	_, err := gateway.NewStaticAuthenticator(map[string]gateway.Principal{
		"short": {Name: "svc", Capabilities: []gateway.Capability{gateway.CapLookup}},
	})
	if err == nil {
		t.Error("accepted a five-character credential")
	}
}

// A malformed body may contain PANs; neither the response nor the log may echo
// it, and it must not reach a backend.
func TestMalformedBodyIsNotEchoed(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, fullPrincipals())

	req, _ := http.NewRequest("POST", srv.URL+"/v1/lookup",
		strings.NewReader(`{"pans":["4111111111111111"`))
	req.Header.Set("Authorization", "Bearer lookup-only-credential-aaaaaa")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
	if strings.Contains(string(body), "4111111111111111") {
		t.Errorf("response echoed the PAN: %s", body)
	}
	if tokenize, _ := u.calls(); len(tokenize) != 0 {
		t.Error("a malformed body was forwarded to the tokenize service")
	}
}

// PAN-bearing responses must not be cached anywhere.
func TestResponsesAreNoStore(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, fullPrincipals())

	raw, _ := json.Marshal(map[string]any{"tokens": []string{"a1b2c3d4e5f60718"}})
	req, _ := http.NewRequest("POST", srv.URL+"/v1/detokenize", strings.NewReader(string(raw)))
	req.Header.Set("Authorization", "Bearer detokenize-credential-cccccc")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

func TestHealthDisclosesNothing(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, fullPrincipals())

	resp, err := srv.Client().Get(srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	for _, leak := range []string{"upstream", "vault", "tokenize", "http://"} {
		if strings.Contains(strings.ToLower(string(body)), leak) {
			t.Errorf("health response mentions %q: %s", leak, body)
		}
	}
}

// The audit trail is what residual risk 4 depends on alongside authz and rate
// limits. It must carry row counts and no PANs.
func TestAuditRecordsRowCountsAndNoPANs(t *testing.T) {
	u := newUpstreams(t)

	var mu sync.Mutex
	var events []gateway.AuditEvent
	auth, err := gateway.NewStaticAuthenticator(fullPrincipals())
	if err != nil {
		t.Fatal(err)
	}
	gw, err := gateway.New(gateway.Config{
		AllowLoopbackHTTP: true, // httptest upstreams are http on 127.0.0.1
		TokenizeUpstream:  u.tokenizeSrv.URL,
		VaultUpstream:     u.vaultSrv.URL,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, auth, auditFunc(func(ev gateway.AuditEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gw.Routes())
	defer srv.Close()

	post(t, srv, "/v1/lookup", "lookup-only-credential-aaaaaa",
		map[string]any{"pans": []string{"4111111111111111", "4012888888881881"}})

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 {
		t.Fatalf("recorded %d events, want 1", len(events))
	}
	ev := events[0]
	if ev.Principal != "reporting" {
		t.Errorf("Principal = %q, want reporting", ev.Principal)
	}
	if ev.Rows != 2 {
		t.Errorf("Rows = %d, want 2", ev.Rows)
	}
	if ev.Capability != gateway.CapLookup {
		t.Errorf("Capability = %q", ev.Capability)
	}
	if ev.Status != http.StatusOK {
		t.Errorf("Status = %d", ev.Status)
	}
	if strings.Contains(ev.Err, "4111") || strings.Contains(ev.Path, "4111") {
		t.Errorf("audit event carries PAN material: %+v", ev)
	}
}

type auditFunc func(gateway.AuditEvent)

func (f auditFunc) Record(_ context.Context, ev gateway.AuditEvent) { f(ev) }

// A failing backend must not become a 200.
func TestUpstreamFailureIsABadGateway(t *testing.T) {
	u := newUpstreams(t)
	srv := newGateway(t, u, 0, fullPrincipals())
	u.tokenizeSrv.Close() // the backend goes away

	status, _, _ := post(t, srv, "/v1/lookup", "lookup-only-credential-aaaaaa",
		map[string]any{"pans": []string{"4111111111111111"}})
	if status != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", status)
	}
}
