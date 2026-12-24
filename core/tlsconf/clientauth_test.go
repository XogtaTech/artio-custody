package tlsconf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// authority writes ca.pem, and returns its path and a function that issues a
// certificate under it with the given usage and expiry.
func authority(t *testing.T, name string) (caFile string, issue func(usage x509.ExtKeyUsage, notAfter time.Time) (cert, key string)) {
	t.Helper()
	dir := t.TempDir()
	write := func(file, typ string, der []byte) string {
		p := filepath.Join(dir, file)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	serial := int64(1)
	return write("ca.pem", "CERTIFICATE", der), func(usage x509.ExtKeyUsage, notAfter time.Time) (string, string) {
		t.Helper()
		serial++
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "leaf"},
			NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: notAfter,
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		n := big.NewInt(serial).String()
		return write(n+".pem", "CERTIFICATE", der), write(n+".key", "PRIVATE KEY", keyDER)
	}
}

// With a client CA the server requires a certificate and verifies it. Only the
// handler running proves that: in TLS 1.3 the client's side of the handshake
// can finish before the server has refused its certificate.
func TestServerRequiresAndVerifiesTheClientCertificate(t *testing.T) {
	estateCA, estate := authority(t, "the same name")
	_, other := authority(t, "the same name")
	later, earlier := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	srvCert, srvKey := estate(x509.ExtKeyUsageServerAuth, later)
	pair := func(cert, key string) [2]string { return [2]string{cert, key} }

	for _, tc := range []struct {
		name     string
		clientCA string
		client   [2]string
		served   bool
	}{
		{"no certificate", estateCA, [2]string{}, false},
		{"another CA's certificate", estateCA, pair(other(x509.ExtKeyUsageClientAuth, later)), false},
		{"an expired certificate", estateCA, pair(estate(x509.ExtKeyUsageClientAuth, earlier)), false},
		{"a server-only certificate", estateCA, pair(estate(x509.ExtKeyUsageServerAuth, later)), false},
		{"a valid certificate", estateCA, pair(estate(x509.ExtKeyUsageClientAuth, later)), true},
		// What a loopback listener without -client-ca still does.
		{"no certificate and no client CA", "", [2]string{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srvCfg, err := Server(srvCert, srvKey, tc.clientCA)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			reached := false
			srv := &http.Server{
				TLSConfig: srvCfg, ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0),
				Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }),
			}
			done := make(chan struct{})
			go func() { defer close(done); _ = srv.ServeTLS(ln, "", "") }()

			cliCfg, err := Client(estateCA, tc.client[0], tc.client[1])
			if err != nil {
				t.Fatal(err)
			}
			tr := &http.Transport{TLSClientConfig: cliCfg}
			client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			resp, err := client.Get("https://" + ln.Addr().String() + "/")
			if err == nil {
				_ = resp.Body.Close()
			}
			tr.CloseIdleConnections()
			_ = srv.Close()
			<-done
			if got := err == nil; got != tc.served || reached != tc.served {
				t.Errorf("answered=%v reached the handler=%v, want both %v (err: %v)", got, reached, tc.served, err)
			}
		})
	}
}

// A client CA that cannot be read or holds no certificate stops the server
// rather than leaving it open.
func TestServerRefusesAnUnusableClientCA(t *testing.T) {
	cert, key := writeCert(t)
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, ca := range []string{empty, filepath.Join(t.TempDir(), "absent.pem")} {
		if _, err := Server(cert, key, ca); err == nil {
			t.Errorf("%s was accepted", filepath.Base(ca))
		}
	}
}
