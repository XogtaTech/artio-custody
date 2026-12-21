package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/core/tlsconf"
)

// The upstreams carry card numbers: https, or loopback http under
// -allow-loopback-http (warned in run()), never http to another host.
func TestUpstreamLinkPolicy(t *testing.T) {
	for _, allow := range []bool{false, true} {
		_, err := upstreamTLSConfig("http://tokenize.internal:8081", "http://vaultsvc.internal:8443", "", "", "", allow)
		if !errors.Is(err, tlsconf.ErrPlaintextLink) {
			t.Fatalf("remote http, allow=%v: want ErrPlaintextLink, got %v", allow, err)
		}
	}
	if _, err := upstreamTLSConfig("http://127.0.0.1:8081", "http://127.0.0.1:8443", "", "", "", false); !errors.Is(err, tlsconf.ErrPlaintextLink) {
		t.Fatalf("loopback http without the flag: want ErrPlaintextLink, got %v", err)
	}
	cfg, err := upstreamTLSConfig("http://127.0.0.1:8081", "http://[::1]:8443", "", "", "", true)
	if err != nil || cfg != nil {
		t.Fatalf("loopback http with the flag: cfg %v, err %v", cfg, err)
	}
	ca := writeCA(t)
	if _, err := upstreamTLSConfig("https://127.0.0.1:8081", "http://127.0.0.1:8443", ca, "", "", true); err == nil {
		t.Fatal("mixed TLS and plaintext upstreams were accepted")
	}
	if _, err := upstreamTLSConfig("https://tokenize.internal:8081", "https://vaultsvc.internal:8443", "", "", "", false); err == nil {
		t.Fatal("https upstreams without -upstream-ca were accepted")
	}
	cfg, err = upstreamTLSConfig("https://tokenize.internal:8081", "https://vaultsvc.internal:8443", ca, "", "", false)
	if err != nil || cfg == nil || cfg.RootCAs == nil {
		t.Fatalf("https upstreams with a CA: cfg %v, err %v", cfg, err)
	}
}

func writeCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "estate-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
