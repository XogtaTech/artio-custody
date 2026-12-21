package keys

import (
	"errors"
	"net"
	"strings"
	"testing"

	"github.com/xogtatech/artio-custody/core/netproxy/proxytest"
)

// The Vault link honours HTTPS_PROXY/NO_PROXY: the request goes through an
// HTTP CONNECT tunnel, and TLS inside it is verified against the Vault's own
// name with VAULT_CACERT, never against the proxy.

func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
		"NO_PROXY", "no_proxy", "KUBERNETES_SERVICE_HOST", VaultSkipVerifyEnv} {
		t.Setenv(k, "")
	}
}

func port(t *testing.T, addr string) string {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestVaultThroughConnectProxy(t *testing.T) {
	clearProxyEnv(t)
	ca := newTestCA(t, "vault-ca")
	srv, hits := fakeVault(t, ca.leaf(t, []string{"vault.corp.example"}, nil))
	px := proxytest.New(t, srv.Listener.Addr().String())
	t.Setenv("HTTPS_PROXY", px.URL())

	dest := "vault.corp.example:" + port(t, srv.Listener.Addr().String())
	if err := connect("https://"+dest, ca.file); err != nil {
		t.Fatalf("Vault through the proxy: %v", err)
	}
	if got := px.Targets(); len(got) != 1 || got[0] != dest {
		t.Fatalf("proxy tunnels = %v, want one CONNECT to %s", got, dest)
	}
	if hits.Load() != 1 {
		t.Fatalf("login requests: got %d, want 1", hits.Load())
	}
}

func TestVaultThroughProxyStillVerifiesTheVault(t *testing.T) {
	clearProxyEnv(t)
	ca := newTestCA(t, "vault-ca")
	// Trusted CA, but the certificate names another host: the proxy tunnels,
	// and the handshake inside the tunnel refuses it.
	srv, hits := fakeVault(t, ca.leaf(t, []string{"other.corp.example"}, nil))
	px := proxytest.New(t, srv.Listener.Addr().String())
	t.Setenv("HTTPS_PROXY", px.URL())

	err := connect("https://vault.corp.example:"+port(t, srv.Listener.Addr().String()), ca.file)
	if err == nil {
		t.Fatal("a Vault certificate for another name was accepted through the proxy")
	}
	if !isCertError(err) {
		t.Fatalf("want a certificate error, got %v", err)
	}
	if len(px.Targets()) != 1 {
		t.Fatalf("the proxy did not carry the attempt: %v", px.Targets())
	}
	if hits.Load() != 0 {
		t.Fatalf("a request reached the misnamed Vault (%d)", hits.Load())
	}
}

func TestVaultNoProxyBypass(t *testing.T) {
	clearProxyEnv(t)
	ca := newTestCA(t, "vault-ca")
	srv, _ := fakeVault(t, ca.leaf(t, []string{"vault.corp.example"}, nil))
	px := proxytest.New(t, srv.Listener.Addr().String())
	t.Setenv("HTTPS_PROXY", px.URL())
	t.Setenv("NO_PROXY", ".invalid")

	// Direct, so .invalid never resolves and the call fails; what
	// matters is that the proxy was never asked.
	_ = connect("https://vault.invalid:"+port(t, srv.Listener.Addr().String()), ca.file)
	if got := px.Targets(); len(got) != 0 {
		t.Fatalf("NO_PROXY host went through the proxy: %v", got)
	}
}

func TestVaultLoopbackAlwaysDirect(t *testing.T) {
	clearProxyEnv(t)
	ca := newTestCA(t, "vault-ca")
	srv, hits := fakeVault(t, ca.leaf(t, nil, []net.IP{net.IPv4(127, 0, 0, 1)}))
	px := proxytest.New(t, srv.Listener.Addr().String())
	t.Setenv("HTTPS_PROXY", px.URL())

	if err := connect(srv.URL, ca.file); err != nil {
		t.Fatal(err)
	}
	if got := px.Targets(); len(got) != 0 {
		t.Fatalf("a loopback Vault went through the proxy: %v", got)
	}
	if hits.Load() != 1 {
		t.Fatalf("login requests: got %d, want 1", hits.Load())
	}
}

func TestVaultMalformedProxyRefused(t *testing.T) {
	clearProxyEnv(t)
	ca := newTestCA(t, "vault-ca")
	srv, hits := fakeVault(t, ca.leaf(t, nil, []net.IP{net.IPv4(127, 0, 0, 1)}))
	t.Setenv("HTTPS_PROXY", "http://user:s3cret@proxy.corp.example:port")

	err := connect(srv.URL, ca.file)
	if err == nil {
		t.Fatal("a malformed HTTPS_PROXY was accepted")
	}
	if !strings.Contains(err.Error(), "HTTPS_PROXY") || strings.Contains(err.Error(), "s3cret") {
		t.Fatalf("error must name HTTPS_PROXY and not echo its value: %v", err)
	}
	if errors.Is(err, ErrVaultSkipVerify) || hits.Load() != 0 {
		t.Fatalf("refused for the wrong reason or after a request: %v (%d)", err, hits.Load())
	}
}
