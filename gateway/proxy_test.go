package gateway

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// The upstream links use the estate's proxy rule: HTTPS_PROXY and NO_PROXY
// are honoured, host-local addresses never go to the proxy, a malformed proxy
// is refused.
func TestUpstreamTransportUsesProxyRule(t *testing.T) {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
		"NO_PROXY", "no_proxy", "KUBERNETES_SERVICE_HOST"} {
		t.Setenv(k, "")
	}
	t.Setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
	t.Setenv("NO_PROXY", ".svc")
	tr, err := upstreamTransport(nil)
	if err != nil {
		t.Fatal(err)
	}
	for dest, want := range map[string]string{
		"https://vault.example:8443/v1/detokenize": "proxy.corp.example:3128",
		"https://tok.artio.svc:8443/v1/tokenize":   "",
		"https://[fe80::1]:8443/":                  "",
		"https://127.0.0.1:8443/":                  "",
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
	t.Setenv("HTTPS_PROXY", "ftp://proxy:21")
	if _, err := upstreamTransport(nil); err == nil || !strings.Contains(err.Error(), "HTTPS_PROXY") {
		t.Fatalf("malformed HTTPS_PROXY: err = %v", err)
	}
}
