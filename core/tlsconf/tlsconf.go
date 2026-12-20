// Package tlsconf builds the TLS configurations the services share.
//
// The gateway has always terminated TLS, because it is the door a source
// system knocks on. Everything behind it spoke plaintext and was kept honest
// by docker network membership — which works exactly as long as the whole
// estate is one machine. Across hosts the PAN hop, the key hop and the
// database hop are all on a wire, so each one is a listener that needs a
// certificate and a caller that needs to check it.
//
// Two functions, deliberately: a server that asks for a client certificate and
// a client that presents one. Both sides of every hop are configured from the
// same estate CA, so a service that trusts the CA trusts exactly the estate
// and nothing else.
package tlsconf

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Server configures a listener. TLS 1.2 is the floor PCI DSS requires; 1.3 is
// what anything modern will negotiate. A non-empty clientCA turns the listener
// into a mutual one: the certificate is checked before a request body is read,
// which is earlier than any credential in that body can be.
// MinVersion is TLS 1.3 for every link between this estate's own services.
//
// TLS 1.3 is where Go negotiates the hybrid post-quantum key exchange,
// X25519MLKEM768, by default; TLS 1.2 has no post-quantum option, so a 1.2
// floor would let a session fall back to a key exchange that traffic recorded
// today could be decrypted from later. Every caller of these services is this
// estate's own Go code, so nothing needs 1.2.
const MinVersion = tls.VersionTLS13

// OutsideMinVersion is the floor for links to systems outside this estate,
// such as HashiCorp Vault: TLS 1.3, unless ARTIO_TLS_MIN=1.2 is set for an
// older server that cannot speak it. A 1.2 session has no post-quantum key
// exchange, so lowering it is a decision the operator makes explicitly.
func OutsideMinVersion() uint16 {
	if strings.TrimSpace(os.Getenv("ARTIO_TLS_MIN")) == "1.2" {
		return tls.VersionTLS12
	}
	return tls.VersionTLS13
}

func Server(certFile, keyFile, clientCA string) (*tls.Config, error) {
	if certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("tlsconf: a server needs both a certificate and a key")
	}
	// Loaded here rather than left to ListenAndServeTLS so an unreadable or
	// mismatched pair fails at startup, next to the flag that named it.
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("tlsconf: loading %s and %s: %w", certFile, keyFile, err)
	}
	cfg := &tls.Config{MinVersion: MinVersion, Certificates: []tls.Certificate{pair}}
	if clientCA == "" {
		return cfg, nil
	}
	pool, err := poolFrom(clientCA)
	if err != nil {
		return nil, err
	}
	cfg.ClientCAs = pool
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	return cfg, nil
}

// Client configures a caller. caFile is the estate CA it verifies the service
// against; certFile and keyFile are the certificate it presents when that
// service asks for one.
//
// There is no insecure-skip option. A service that cannot verify the vault it
// is about to send a card number to should stop, and an option to proceed
// anyway is one that ends up in a deployment.
func Client(caFile, certFile, keyFile string) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: MinVersion}
	if caFile != "" {
		pool, err := poolFrom(caFile)
		if err != nil {
			return nil, err
		}
		cfg.RootCAs = pool
	}
	switch {
	case certFile == "" && keyFile == "":
	case certFile == "" || keyFile == "":
		return nil, fmt.Errorf("tlsconf: a client certificate needs both a certificate and a key")
	default:
		pair, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, fmt.Errorf("tlsconf: loading %s and %s: %w", certFile, keyFile, err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return cfg, nil
}

func poolFrom(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path) // #nosec G304 -- the path comes from the operator's flags, environment or configuration
	if err != nil {
		return nil, fmt.Errorf("tlsconf: reading CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("tlsconf: %s contains no usable certificates", path)
	}
	return pool, nil
}

// SkipVerifyFromEnv reads a boolean such as VAULT_SKIP_VERIFY the way Vault's
// own client does: unset or empty is false, a value strconv.ParseBool accepts
// (1, t, true, 0, f, false, any case) is that value, and anything else is an
// error. It used to be "any non-empty value", so VAULT_SKIP_VERIFY=false turned
// verification off, the opposite of what it says.
func SkipVerifyFromEnv(name string) (bool, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s=%q is not a boolean (use true or false)", name, v)
	}
	return b, nil
}
