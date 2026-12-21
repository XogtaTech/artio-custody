package vaultclient

import (
	"bytes"
	"crypto/tls"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/xogtatech/artio-custody/core/tlsconf"
)

// The own-link rule is enforced by New itself, so a caller other than
// cmd/tokenize cannot hand the sealed-PAN link a plaintext, credentialed or
// unverified endpoint.
func TestNewEnforcesOwnLinkRule(t *testing.T) {
	refused := []struct {
		name  string
		cfg   Config
		errIs error
	}{
		{"http to a remote host", Config{Endpoint: "http://vault.example:8444"}, tlsconf.ErrPlaintextLink},
		{"http to a remote host, even with the flag", Config{Endpoint: "http://vault.example:8444", AllowLoopbackHTTP: true}, tlsconf.ErrPlaintextLink},
		{"http to loopback without the flag", Config{Endpoint: "http://127.0.0.1:8444"}, tlsconf.ErrPlaintextLink},
		{"a name that only starts with localhost", Config{Endpoint: "http://localhost.evil.example:8444", AllowLoopbackHTTP: true}, tlsconf.ErrPlaintextLink},
		{"credentials in the URL", Config{Endpoint: "https://user:pw@vault.example:8444"}, nil},
		{"another scheme", Config{Endpoint: "ftp://vault.example"}, nil},
		// nosemgrep: go.lang.security.audit.crypto.missing-ssl-minversion.missing-ssl-minversion,problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification -- _test.go only: proves skip-verify is refused
		{"skip-verify", Config{Endpoint: "https://vault.example:8444", TLS: &tls.Config{InsecureSkipVerify: true}}, tlsconf.ErrSkipVerify}, // #nosec G402 -- test proves it is refused
	}
	for _, c := range refused {
		c.cfg.Credential = "synthetic-secret"
		_, err := New(c.cfg)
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

	if _, err := New(Config{Endpoint: "https://vault.example:8444", Credential: "synthetic-secret",
		TLS: &tls.Config{MinVersion: tls.VersionTLS13}}); err != nil {
		t.Fatalf("https endpoint refused: %v", err)
	}
	var logs bytes.Buffer
	if _, err := New(Config{Endpoint: "http://127.0.0.1:8444", Credential: "synthetic-secret",
		AllowLoopbackHTTP: true, Logger: slog.New(slog.NewTextHandler(&logs, nil))}); err != nil {
		t.Fatalf("loopback http with the flag refused: %v", err)
	}
	if !strings.Contains(logs.String(), "PLAINTEXT LINK") || !strings.Contains(logs.String(), "level=WARN") {
		t.Fatalf("loopback http was not warned about: %q", logs.String())
	}
}
