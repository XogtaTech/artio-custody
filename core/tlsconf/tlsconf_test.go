package tlsconf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeCert writes a self-signed certificate for 127.0.0.1 and its key, and
// returns their paths. The certificate is its own CA.
func writeCert(t *testing.T) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "tlsconf test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// A link between two of this estate's services is TLS 1.3 with the hybrid
// post-quantum key exchange, not merely allowed to be.
func TestServicesNegotiatePostQuantumKeyExchange(t *testing.T) {
	certFile, keyFile := writeCert(t)
	srvCfg, err := Server(certFile, keyFile, "")
	if err != nil {
		t.Fatal(err)
	}
	cliCfg, err := Client(certFile, "", "")
	if err != nil {
		t.Fatal(err)
	}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.(*tls.Conn).Handshake()
	}()

	conn, err := tls.Dial("tcp", ln.Addr().String(), cliCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	st := conn.ConnectionState()
	if st.Version != tls.VersionTLS13 {
		t.Fatalf("negotiated %s, want TLS 1.3", tls.VersionName(st.Version))
	}
	if st.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("key exchange %s, want X25519MLKEM768", st.CurveID)
	}
}

// A client that offers at most TLS 1.2 is refused: 1.2 has no post-quantum
// key exchange.
func TestServerRefusesTLS12(t *testing.T) {
	certFile, keyFile := writeCert(t)
	srvCfg, err := Server(certFile, keyFile, "")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.(*tls.Conn).Handshake()
	}()

	cli, err := Client(certFile, "", "")
	if err != nil {
		t.Fatal(err)
	}
	cli.MinVersion = tls.VersionTLS12
	cli.MaxVersion = tls.VersionTLS12
	if conn, err := tls.Dial("tcp", ln.Addr().String(), cli); err == nil {
		conn.Close()
		t.Fatal("a TLS 1.2 client was accepted")
	}
}

// Links to outside systems are TLS 1.3 by default, and ARTIO_TLS_MIN=1.2 is the
// one explicit way down for an older server.
func TestOutsideMinVersion(t *testing.T) {
	t.Setenv("ARTIO_TLS_MIN", "")
	if OutsideMinVersion() != tls.VersionTLS13 {
		t.Fatal("the default is not TLS 1.3")
	}
	t.Setenv("ARTIO_TLS_MIN", "1.2")
	if OutsideMinVersion() != tls.VersionTLS12 {
		t.Fatal("ARTIO_TLS_MIN=1.2 did not lower the floor")
	}
}

func TestSkipVerifyFromEnv(t *testing.T) {
	for _, c := range []struct {
		val     string
		want    bool
		wantErr bool
	}{
		{"", false, false}, {"false", false, false}, {"0", false, false}, {"FALSE", false, false},
		{"true", true, false}, {"1", true, false}, {" True ", true, false},
		{"yes", false, true}, {"no", false, true}, {"off", false, true},
	} {
		t.Setenv("ARTIO_TEST_SKIP_VERIFY", c.val)
		got, err := SkipVerifyFromEnv("ARTIO_TEST_SKIP_VERIFY")
		if got != c.want || (err != nil) != c.wantErr {
			t.Errorf("%q: got %v, %v; want %v, error %v", c.val, got, err, c.want, c.wantErr)
		}
	}
}
