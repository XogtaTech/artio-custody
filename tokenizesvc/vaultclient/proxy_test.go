package vaultclient

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
		"NO_PROXY", "no_proxy", "KUBERNETES_SERVICE_HOST"} {
		t.Setenv(k, "")
	}
}

// The vault link uses the estate's proxy rule: HTTPS_PROXY and NO_PROXY are
// honoured, host-local addresses never go to the proxy, a malformed proxy is
// refused by New.
func TestNewUsesProxyRule(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
	t.Setenv("NO_PROXY", ".svc")
	c, err := New(Config{Endpoint: "https://vault.example:8444", Credential: "synthetic-secret"})
	if err != nil {
		t.Fatal(err)
	}
	tr := c.http.Transport.(*http.Transport)
	for dest, want := range map[string]string{
		"https://vault.example:8444/v1/store":       "proxy.corp.example:3128",
		"https://vault.tok.svc:8444/v1/store":       "",
		"https://169.254.169.254/latest/meta-data/": "",
		"https://127.0.0.1:8444/v1/store":           "",
	} {
		u, _ := url.Parse(dest)
		p, err := tr.Proxy(&http.Request{URL: u})
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if p != nil {
			got = p.Host
		}
		if got != want {
			t.Errorf("%s: proxy %q, want %q", dest, got, want)
		}
	}

	t.Setenv("HTTPS_PROXY", "http://user:s3cret@proxy:notaport")
	_, err = New(Config{Endpoint: "https://vault.example:8444", Credential: "synthetic-secret"})
	if err == nil || !strings.Contains(err.Error(), "HTTPS_PROXY") || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("malformed HTTPS_PROXY: err = %v", err)
	}
}
