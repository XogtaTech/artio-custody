// Command revealtoken is a test issuer for reveal identity tokens.
//
// In a deployment the workload identity token an engine presents to a reveal
// endpoint comes from a real issuer: Artio Orchestra's per-run issuer, a
// Kubernetes projected service-account token, a platform's workload identity.
// A test environment has none of those, so this stands in for one: it makes an
// RSA issuer key and its JWKS, and signs short-lived RS256 tokens for a named
// principal and audience. It lives in core, beside envtool, because it needs
// only the standard library; it is not part of any service.
//
//	revealtoken -keygen -key issuer.pem -jwks jwks.json
//	revealtoken -key issuer.pem -iss https://issuer.test -aud artio-custody \
//	    -sub payments/chargeback-recon -run-id run-42 -ttl 15m > token
package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "revealtoken:", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		keygen  = flag.Bool("keygen", false, "generate an issuer key (-key) and its JWKS (-jwks)")
		keyPath = flag.String("key", "", "issuer private key, PEM (written by -keygen, read otherwise)")
		jwks    = flag.String("jwks", "", "JWKS output for -keygen")
		iss     = flag.String("iss", "", "issuer (iss)")
		aud     = flag.String("aud", "", "audience (aud); comma-separated for several")
		sub     = flag.String("sub", "", "principal (sub)")
		runID   = flag.String("run-id", "", "run_id claim")
		job     = flag.String("job", "", "job claim")
		purpose = flag.String("purpose", "", "artio_purpose claim: binds the token to one purpose")
		ttl     = flag.Duration("ttl", 15*time.Minute, "lifetime")
	)
	flag.Parse()
	if *keyPath == "" {
		return errors.New("-key is required")
	}
	if *keygen {
		return doKeygen(*keyPath, *jwks)
	}
	if *iss == "" || *aud == "" || *sub == "" {
		return errors.New("-iss, -aud and -sub are required")
	}
	key, err := readKey(*keyPath)
	if err != nil {
		return err
	}
	now := time.Now()
	claims := map[string]any{
		"iss": *iss, "sub": *sub, "iat": now.Unix(), "nbf": now.Unix(),
		"exp": now.Add(*ttl).Unix(), "jti": randomID(),
	}
	if auds := strings.Split(*aud, ","); len(auds) == 1 {
		claims["aud"] = auds[0]
	} else {
		claims["aud"] = auds
	}
	for k, v := range map[string]string{"run_id": *runID, "job": *job, "artio_purpose": *purpose} {
		if v != "" {
			claims[k] = v
		}
	}
	tok, err := sign(key, claims)
	if err != nil {
		return err
	}
	fmt.Println(tok)
	return nil
}

func doKeygen(keyPath, jwksPath string) error {
	if jwksPath == "" {
		return errors.New("-keygen needs -jwks")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048) // nosemgrep: go.lang.security.audit.crypto.use_of_weak_rsa_key.use-of-weak-rsa-key -- the issuer key of a test-only token tool (see the package doc); RSA-2048 matches the RS256 issuers it stands in for
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return err
	}
	doc := map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid(&key.PublicKey),
		"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
	}}}
	out, _ := json.MarshalIndent(doc, "", "  ")
	return os.WriteFile(jwksPath, append(out, '\n'), 0o644) // #nosec G306 -- the JWKS holds only the issuer's public key, which verifiers must be able to read
}

func readKey(path string) (*rsa.PrivateKey, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- -key, the operator's own issuer key file for this local test tool
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(raw)
	if blk == nil {
		return nil, errors.New("key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("key is not RSA")
	}
	return rk, nil
}

// kid is the RFC 7638 thumbprint, as Orchestra's issuer names its keys.
func kid(pub *rsa.PublicKey) string {
	canon := fmt.Sprintf(`{"e":"%s","kty":"RSA","n":"%s"}`,
		b64(big.NewInt(int64(pub.E)).Bytes()), b64(pub.N.Bytes()))
	sum := sha256.Sum256([]byte(canon))
	return b64(sum[:])
}

func sign(key *rsa.PrivateKey, claims map[string]any) (string, error) {
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid(&key.PublicKey)})
	c, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signing := b64(h) + "." + b64(c)
	digest := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signing + "." + b64(sig), nil
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func randomID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return b64(b[:])
}
