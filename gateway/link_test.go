package gateway_test

import (
	"bytes"
	"crypto/tls"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/xogtatech/artio-custody/core/tlsconf"
	"github.com/xogtatech/artio-custody/gateway"
)

// The own-link rule is enforced by gateway.New itself, so a caller other than
// cmd/gateway cannot point the card-carrying upstreams at plaintext,
// credentialed or unverified links.
func TestNewEnforcesOwnLinkRule(t *testing.T) {
	auth, err := gateway.NewStaticAuthenticator(nil)
	if err != nil {
		t.Fatal(err)
	}
	const remote, loop = "https://backend.example:8443", "http://127.0.0.1:8444"
	refused := []struct {
		name  string
		cfg   gateway.Config
		errIs error
	}{
		{"http tokenize upstream to a remote host",
			gateway.Config{TokenizeUpstream: "http://tok.example:8443", VaultUpstream: remote}, tlsconf.ErrPlaintextLink},
		{"http vault upstream to a remote host, even with the flag",
			gateway.Config{TokenizeUpstream: "http://127.0.0.1:1", VaultUpstream: "http://vault.example:8443", AllowLoopbackHTTP: true}, tlsconf.ErrPlaintextLink},
		{"loopback http without the flag",
			gateway.Config{TokenizeUpstream: loop, VaultUpstream: loop}, tlsconf.ErrPlaintextLink},
		{"credentials in the URL",
			gateway.Config{TokenizeUpstream: remote, VaultUpstream: "https://gw:pw@vault.example:8443"}, nil},
		{"one upstream plaintext, the other TLS",
			gateway.Config{TokenizeUpstream: loop, VaultUpstream: "https://127.0.0.1:8445", AllowLoopbackHTTP: true}, nil},
		// nosemgrep: go.lang.security.audit.crypto.missing-ssl-minversion.missing-ssl-minversion,problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification -- _test.go only: proves skip-verify is refused
		{"skip-verify", gateway.Config{TokenizeUpstream: remote, VaultUpstream: remote, UpstreamTLS: &tls.Config{InsecureSkipVerify: true}}, tlsconf.ErrSkipVerify}, // #nosec G402 -- test proves it is refused
	}
	for _, c := range refused {
		_, err := gateway.New(c.cfg, auth, nil)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if c.errIs != nil && !errors.Is(err, c.errIs) {
			t.Errorf("%s: want %v, got %v", c.name, c.errIs, err)
		}
		if strings.Contains(err.Error(), "pw@") {
			t.Errorf("%s: error repeats the URL's credentials: %v", c.name, err)
		}
	}

	if _, err := gateway.New(gateway.Config{TokenizeUpstream: remote, VaultUpstream: remote,
		UpstreamTLS: &tls.Config{MinVersion: tls.VersionTLS13}}, auth, nil); err != nil {
		t.Fatalf("https upstreams refused: %v", err)
	}
	var logs bytes.Buffer
	if _, err := gateway.New(gateway.Config{TokenizeUpstream: loop, VaultUpstream: loop, AllowLoopbackHTTP: true,
		Logger: slog.New(slog.NewTextHandler(&logs, nil))}, auth, nil); err != nil {
		t.Fatalf("loopback http with the flag refused: %v", err)
	}
	if !strings.Contains(logs.String(), "PLAINTEXT LINK") || !strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("loopback http was not warned about: %q", logs.String())
	}
}
