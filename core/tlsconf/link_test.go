package tlsconf

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/url"
	"testing"
)

func TestCheckLink(t *testing.T) {
	cases := []struct {
		name      string
		url       string
		allow     bool
		wantErr   bool
		plaintext bool
	}{
		{"https remote", "https://vault.internal:8200", false, false, false},
		{"https loopback", "https://127.0.0.1:8200", false, false, false},
		{"remote http refused", "http://vault.internal:8200", false, true, false},
		{"remote http refused even with the flag", "http://vault.internal:8200", true, true, false},
		{"remote IP http refused with the flag", "http://10.0.0.5:8200", true, true, false},
		{"loopback http without the flag refused", "http://127.0.0.1:8200", false, true, false},
		{"localhost http without the flag refused", "http://localhost:8200", false, true, false},
		{"loopback http with the flag allowed", "http://127.0.0.1:8200", true, false, true},
		{"127/8 with the flag allowed", "http://127.10.0.1:8200", true, false, true},
		{"ipv6 loopback with the flag allowed", "http://[::1]:8200", true, false, true},
		{"localhost with the flag allowed", "http://LOCALHOST:8200", true, false, true},
		{"localhost-looking name refused", "http://localhost.evil.example:8200", true, true, false},
		{"other scheme refused", "ftp://vault:21", true, true, false},
		{"no host refused", "https:///v1", false, true, false},
		{"userinfo refused", "https://u:p@vault:8200", false, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pt, err := CheckLink("-vault-addr", c.url, c.allow)
			if (err != nil) != c.wantErr {
				t.Fatalf("CheckLink(%q, allow=%v) err = %v, want error %v", c.url, c.allow, err, c.wantErr)
			}
			if pt != c.plaintext {
				t.Fatalf("plaintext = %v, want %v", pt, c.plaintext)
			}
		})
	}
	if _, err := CheckLink("x", "http://vault.internal", true); !errors.Is(err, ErrPlaintextLink) {
		t.Fatalf("remote http error does not wrap ErrPlaintextLink: %v", err)
	}
}

func TestLoopbackHTTPAllowed(t *testing.T) {
	t.Setenv(AllowLoopbackHTTPEnv, "")
	if ok, err := LoopbackHTTPAllowed(false); ok || err != nil {
		t.Fatalf("unset: %v, %v", ok, err)
	}
	if ok, err := LoopbackHTTPAllowed(true); !ok || err != nil {
		t.Fatalf("flag: %v, %v", ok, err)
	}
	t.Setenv(AllowLoopbackHTTPEnv, "1")
	if ok, err := LoopbackHTTPAllowed(false); !ok || err != nil {
		t.Fatalf("env 1: %v, %v", ok, err)
	}
	t.Setenv(AllowLoopbackHTTPEnv, "yes please")
	if _, err := LoopbackHTTPAllowed(false); err == nil {
		t.Fatal("a non-boolean value was accepted")
	}
}

func TestSameOriginRedirect(t *testing.T) {
	req := func(s string) *http.Request {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: u}
	}
	via := func(s string) []*http.Request { return []*http.Request{req(s)} }
	refused := []struct{ name, to, from string }{
		{"https to http", "http://vault:8200/x", "https://vault:8200/"},
		{"https to loopback http", "http://127.0.0.1/x", "https://vault:8200/"},
		// The review's case: https to https on another host replays
		// X-Vault-Token and a 307/308 body there.
		{"https to another host", "https://vault2:8200/x", "https://vault:8200/"},
		{"https to another port", "https://vault:8201/x", "https://vault:8200/"},
		{"https default port to another", "https://vault:8443/x", "https://vault/"},
		{"loopback to another loopback port", "http://127.0.0.1:9/x", "http://127.0.0.1:8/"},
		{"loopback http to remote http", "http://remote:9/x", "http://127.0.0.1:8/"},
		{"loopback http to https", "https://127.0.0.1:8/x", "http://127.0.0.1:8/"},
	}
	for _, c := range refused {
		if err := SameOriginRedirect(req(c.to), via(c.from)); !errors.Is(err, ErrRedirectOffOrigin) {
			t.Errorf("%s: %s -> %s allowed: %v", c.name, c.from, c.to, err)
		}
	}
	allowed := []struct{ name, to, from string }{
		{"same origin", "https://vault:8200/v1/y", "https://vault:8200/v1/x"},
		{"explicit default port", "https://VAULT:443/y", "https://vault/x"},
		{"loopback same origin", "http://127.0.0.1:8/y", "http://127.0.0.1:8/x"},
	}
	for _, c := range allowed {
		if err := SameOriginRedirect(req(c.to), via(c.from)); err != nil {
			t.Errorf("%s: %s -> %s refused: %v", c.name, c.from, c.to, err)
		}
	}
	// Each hop is measured against where the request started, not the
	// previous hop.
	chain := []*http.Request{req("https://vault:8200/a"), req("https://vault:8200/b")}
	if err := SameOriginRedirect(req("https://other:8200/c"), chain); !errors.Is(err, ErrRedirectOffOrigin) {
		t.Fatalf("second hop off origin allowed: %v", err)
	}
	long := make([]*http.Request, 10)
	for i := range long {
		long[i] = req("https://vault:8200/")
	}
	if err := SameOriginRedirect(req("https://vault:8200/"), long); err == nil {
		t.Fatal("an eleventh redirect was followed")
	}
}

func TestCheckClientTLS(t *testing.T) {
	if err := CheckClientTLS("x", nil); err != nil {
		t.Fatalf("nil refused: %v", err)
	}
	if err := CheckClientTLS("x", &tls.Config{MinVersion: tls.VersionTLS13}); err != nil {
		t.Fatalf("verifying config refused: %v", err)
	}
	// nosemgrep: go.lang.security.audit.crypto.missing-ssl-minversion.missing-ssl-minversion,problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification -- _test.go only: proves skip-verify is refused
	if err := CheckClientTLS("x", &tls.Config{InsecureSkipVerify: true}); !errors.Is(err, ErrSkipVerify) { // #nosec G402 -- test proves it is refused
		t.Fatalf("skip-verify accepted: %v", err)
	}
}
