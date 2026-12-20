package keys

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Vault's certificate chain and host name are always verified. These tests
// run real TLS handshakes against a stand-in Vault, the AppRole login being
// the first request NewVaultProvider makes.

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	file string
}

func newTestCA(t *testing.T, name string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), name+".pem")
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: cert, key: key, file: file}
}

// leaf issues a server certificate naming only the given DNS names and IPs.
func (ca *testCA) leaf(t *testing.T, dns []string, ips []net.IP) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "vault"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// fakeVault answers the AppRole login over TLS with the given certificate and
// counts the requests that got past the handshake.
func fakeVault(t *testing.T, cert tls.Certificate) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/v1/auth/approle/login" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"auth":{"client_token":"t","lease_duration":3600}}`))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, &hits
}

func connect(addr, caFile string) error {
	_, err := NewVaultProvider(context.Background(), VaultConfig{
		Address:    addr,
		RoleID:     "role",
		SecretID:   "secret",
		CACertFile: caFile,
		Timeout:    5 * time.Second,
	})
	return err
}

func isCertError(err error) bool {
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var verify *tls.CertificateVerificationError
	return errors.As(err, &unknown) || errors.As(err, &host) || errors.As(err, &verify)
}

func TestVaultTLSTrustedPrivateCA(t *testing.T) {
	t.Setenv(VaultSkipVerifyEnv, "")
	ca := newTestCA(t, "vault-ca")
	srv, hits := fakeVault(t, ca.leaf(t, nil, []net.IP{net.IPv4(127, 0, 0, 1)}))

	if err := connect(srv.URL, ca.file); err != nil {
		t.Fatalf("a Vault signed by the VAULT_CACERT CA was refused: %v", err)
	}
	if hits.Load() != 1 {
		t.Fatalf("login requests: got %d, want 1", hits.Load())
	}
}

func TestVaultTLSUntrustedCARefused(t *testing.T) {
	t.Setenv(VaultSkipVerifyEnv, "")
	signer := newTestCA(t, "vault-ca")
	other := newTestCA(t, "other-ca")
	srv, hits := fakeVault(t, signer.leaf(t, nil, []net.IP{net.IPv4(127, 0, 0, 1)}))

	for name, caFile := range map[string]string{"another CA": other.file, "system roots": ""} {
		err := connect(srv.URL, caFile)
		if err == nil {
			t.Fatalf("%s: a Vault signed by an untrusted CA was accepted", name)
		}
		if !isCertError(err) {
			t.Fatalf("%s: want a certificate verification error, got %v", name, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("a request reached the untrusted Vault (%d)", hits.Load())
	}
}

func TestVaultTLSHostnameMismatchRefused(t *testing.T) {
	t.Setenv(VaultSkipVerifyEnv, "")
	ca := newTestCA(t, "vault-ca")
	// Signed by the trusted CA, but names only vault.internal; the client
	// dials 127.0.0.1.
	srv, hits := fakeVault(t, ca.leaf(t, []string{"vault.internal"}, nil))

	err := connect(srv.URL, ca.file)
	if err == nil {
		t.Fatal("a Vault certificate for another host name was accepted")
	}
	var host x509.HostnameError
	if !errors.As(err, &host) {
		t.Fatalf("want a host name error, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("a request reached the misnamed Vault (%d)", hits.Load())
	}
}

func TestVaultSkipVerifyTrueRefusedBeforeAnyRequest(t *testing.T) {
	ca := newTestCA(t, "vault-ca")
	srv, hits := fakeVault(t, ca.leaf(t, nil, []net.IP{net.IPv4(127, 0, 0, 1)}))

	for _, v := range []string{"true", "1", "TRUE", " t "} {
		t.Setenv(VaultSkipVerifyEnv, v)
		err := connect(srv.URL, ca.file)
		if !errors.Is(err, ErrVaultSkipVerify) {
			t.Fatalf("VAULT_SKIP_VERIFY=%q: want ErrVaultSkipVerify, got %v", v, err)
		}
		if !strings.Contains(err.Error(), "VAULT_CACERT") {
			t.Fatalf("the refusal does not name VAULT_CACERT: %v", err)
		}
		_, err = NewProvider(context.Background(), ProviderConfig{
			VaultAddress: srv.URL, RoleID: "role", SecretID: "secret",
			VaultCACertFile: ca.file,
		})
		if !errors.Is(err, ErrVaultSkipVerify) {
			t.Fatalf("NewProvider, VAULT_SKIP_VERIFY=%q: want ErrVaultSkipVerify, got %v", v, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("a request was sent with VAULT_SKIP_VERIFY=true (%d)", hits.Load())
	}
}

func TestCheckVaultSkipVerifyEnv(t *testing.T) {
	for _, c := range []struct {
		val     string
		refused bool
		skipErr bool
	}{
		{"", false, false}, {"false", false, false}, {"0", false, false}, {"FALSE", false, false},
		{"true", true, true}, {"1", true, true}, {" True ", true, true},
		{"yes", true, false}, {"no", true, false}, {"off", true, false},
	} {
		t.Setenv(VaultSkipVerifyEnv, c.val)
		err := CheckVaultSkipVerifyEnv()
		if (err != nil) != c.refused || errors.Is(err, ErrVaultSkipVerify) != c.skipErr {
			t.Errorf("%q: got %v; want refused %v, skip-verify refusal %v", c.val, err, c.refused, c.skipErr)
		}
	}
}
