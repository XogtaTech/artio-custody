package tlsconf

import (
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

func TestNoDowngradeRedirect(t *testing.T) {
	req := func(s string) *http.Request {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return &http.Request{URL: u}
	}
	if err := NoDowngradeRedirect(req("http://vault:8200/x"), []*http.Request{req("https://vault:8200/")}); !errors.Is(err, ErrRedirectDowngrade) {
		t.Fatalf("https to http allowed: %v", err)
	}
	if err := NoDowngradeRedirect(req("http://127.0.0.1/x"), []*http.Request{req("https://vault:8200/")}); !errors.Is(err, ErrRedirectDowngrade) {
		t.Fatalf("https to loopback http allowed: %v", err)
	}
	if err := NoDowngradeRedirect(req("https://vault2:8200/x"), []*http.Request{req("https://vault:8200/")}); err != nil {
		t.Fatalf("https to https refused: %v", err)
	}
	if err := NoDowngradeRedirect(req("http://127.0.0.1:9/x"), []*http.Request{req("http://127.0.0.1:8/")}); err != nil {
		t.Fatalf("loopback to loopback refused: %v", err)
	}
	if err := NoDowngradeRedirect(req("http://remote:9/x"), []*http.Request{req("http://127.0.0.1:8/")}); !errors.Is(err, ErrRedirectDowngrade) {
		t.Fatalf("loopback http to remote http allowed: %v", err)
	}
}
