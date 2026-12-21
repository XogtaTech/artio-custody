package main

import (
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/core/netproxy/proxytest"
)

// The client honours HTTPS_PROXY the same way whether or not TLS flags are
// given: the -ca-cert case used to build a transport with no proxy at all.
// Inside the tunnel the certificate is verified against the endpoint's name.
func TestClientThroughConnectProxy(t *testing.T) {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
		"NO_PROXY", "no_proxy", "KUBERNETES_SERVICE_HOST"} {
		t.Setenv(k, "")
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	srv.EnableHTTP2 = false
	srv.StartTLS()
	t.Cleanup(srv.Close)
	// httptest's certificate names example.com (and loopback), nothing else.
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	px := proxytest.New(t, srv.Listener.Addr().String())
	t.Setenv("HTTPS_PROXY", px.URL())

	for _, withTLSFlags := range []bool{false, true} {
		caFile := ""
		if withTLSFlags {
			caFile = ca
		}
		c, err := buildClient(5*time.Second, "", "", caFile)
		if err != nil {
			t.Fatal(err)
		}
		before := len(px.Targets())
		resp, err := c.Get("https://example.com:" + port + "/")
		if withTLSFlags {
			if err != nil {
				t.Fatalf("-ca-cert through the proxy: %v", err)
			}
			_ = resp.Body.Close()
		} else if err == nil {
			// Without -ca-cert the system roots do not trust the test CA.
			t.Fatal("an untrusted endpoint was accepted through the proxy")
		}
		if got := px.Targets(); len(got) != before+1 || got[before] != "example.com:"+port {
			t.Fatalf("tlsFlags=%v: proxy tunnels = %v, want a CONNECT to example.com:%s", withTLSFlags, got, port)
		}
	}

	// The wrong name through the tunnel is refused, -ca-cert or not.
	c, err := buildClient(5*time.Second, "", "", ca)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Get("https://wrong.example.net:" + port + "/"); err == nil {
		t.Fatal("a certificate for another name was accepted through the proxy")
	}

	// NO_PROXY: the proxy is not asked. (.invalid never resolves, so the
	// direct attempt fails fast and nothing leaves the machine.)
	t.Setenv("NO_PROXY", ".invalid")
	c, err = buildClient(5*time.Second, "", "", ca)
	if err != nil {
		t.Fatal(err)
	}
	before := len(px.Targets())
	if resp, err := c.Get("https://127.0.0.1:" + port + "/"); err == nil {
		_ = resp.Body.Close()
	} else {
		t.Fatalf("loopback direct: %v", err)
	}
	if _, err := c.Get("https://endpoint.invalid:" + port + "/"); err == nil {
		t.Fatal("endpoint.invalid answered")
	}
	if got := px.Targets(); len(got) != before {
		t.Fatalf("NO_PROXY or loopback host went through the proxy: %v", got[before:])
	}

	// A malformed proxy is refused with the variable named.
	t.Setenv("HTTPS_PROXY", "http://proxy:notaport")
	if _, err := buildClient(5*time.Second, "", "", ca); err == nil {
		t.Fatal("a malformed HTTPS_PROXY was accepted")
	}
}
