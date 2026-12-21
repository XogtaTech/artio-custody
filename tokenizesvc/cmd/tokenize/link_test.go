package main

import (
	"errors"
	"testing"

	"github.com/xogtatech/artio-custody/core/tlsconf"
)

// The vault service link is https. Plain http is refused unless it is to a
// loopback address and -allow-loopback-http is set; then it is plaintext
// (nil TLS config), and run() logs the warning.
func TestVaultEndpointLinkPolicy(t *testing.T) {
	if _, err := clientTLS("http://vaultsvc.internal:8443", "", "", "", true); !errors.Is(err, tlsconf.ErrPlaintextLink) {
		t.Fatalf("remote http: want ErrPlaintextLink, got %v", err)
	}
	if _, err := clientTLS("http://127.0.0.1:8443", "", "", "", false); !errors.Is(err, tlsconf.ErrPlaintextLink) {
		t.Fatalf("loopback http without the flag: want ErrPlaintextLink, got %v", err)
	}
	cfg, err := clientTLS("http://127.0.0.1:8443", "", "", "", true)
	if err != nil || cfg != nil {
		t.Fatalf("loopback http with the flag: cfg %v, err %v", cfg, err)
	}
	if _, err := clientTLS("http://127.0.0.1:8443", "ca.pem", "", "", true); err == nil {
		t.Fatal("TLS flags on a plaintext endpoint were accepted")
	}
	if _, err := clientTLS("", "", "", "", true); err == nil {
		t.Fatal("an empty endpoint was accepted")
	}
	// https needs the estate CA; given one, the link is TLS.
	if _, err := clientTLS("https://vaultsvc.internal:8443", "", "", "", false); err == nil {
		t.Fatal("https without -vault-ca was accepted")
	}
}
