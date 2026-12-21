package tlsconf

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// Artio's own links — HashiCorp Vault, the vault service behind the tokenize
// service, the gateway's two upstreams, the gateway behind the file tools —
// carry keys and card numbers. Each one is https, with the chain and the host
// name verified. Plain http is refused when the service starts, with one
// exception for development: http to a loopback address (127.0.0.0/8, ::1 or
// localhost), and only when the operator says so with -allow-loopback-http or
// ARTIO_ALLOW_LOOPBACK_HTTP=1. Even then the service logs a warning.
//
// "Always verifies the certificate" means nothing on a link that may be
// plaintext, so the scheme is checked as strictly as the certificate.

// AllowLoopbackHTTPEnv is the environment form of -allow-loopback-http.
const AllowLoopbackHTTPEnv = "ARTIO_ALLOW_LOOPBACK_HTTP"

// AllowLoopbackHTTPFlag is the flag name every service uses.
const AllowLoopbackHTTPFlag = "allow-loopback-http"

// AllowLoopbackHTTPUsage is the flag's help text.
const AllowLoopbackHTTPUsage = "development only: accept plain http to a loopback address (127.0.0.0/8, ::1, " +
	"localhost) on Artio's own links, with a warning (or " + AllowLoopbackHTTPEnv + "=1). " +
	"http to any other host is refused regardless"

// LoopbackHTTPAllowed is the flag, or else the environment variable. A value
// of the variable that is not a boolean is refused rather than read as no.
func LoopbackHTTPAllowed(flag bool) (bool, error) {
	if flag {
		return true, nil
	}
	v := strings.TrimSpace(os.Getenv(AllowLoopbackHTTPEnv))
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("tlsconf: %s=%q is not a boolean (use 1 or 0)", AllowLoopbackHTTPEnv, v)
	}
	return b, nil
}

// ErrPlaintextLink is wrapped by every refusal of an http link.
var ErrPlaintextLink = errors.New("tlsconf: plaintext link refused")

// CheckLink validates the URL of one of Artio's own links. what names it in
// the error ("-vault-addr", "VAULT_ADDR"). It returns whether the link is
// plaintext, which is true only for http to a loopback address under
// allowLoopbackHTTP; the caller logs the warning in its own logger, and
// LinkWarning is its text.
func CheckLink(what, raw string, allowLoopbackHTTP bool) (plaintext bool, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false, fmt.Errorf("tlsconf: %s is not a URL: %w", what, err)
	}
	if u.Host == "" || u.Hostname() == "" {
		return false, fmt.Errorf("tlsconf: %s %q names no host", what, raw)
	}
	if u.User != nil {
		// Credentials belong in their files, never in a URL that is logged.
		return false, fmt.Errorf("tlsconf: %s carries credentials in the URL; give them in their file", what)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return false, nil
	case "http":
	default:
		return false, fmt.Errorf("tlsconf: %s %q: scheme %q is not https", what, u.Redacted(), u.Scheme)
	}
	if !IsLoopbackHost(u.Hostname()) {
		return false, fmt.Errorf("%w: %s is http to %s; Artio's own links are https with the certificate "+
			"verified (plain http is accepted only to a loopback address, for development, with -%s)",
			ErrPlaintextLink, what, u.Hostname(), AllowLoopbackHTTPFlag)
	}
	if !allowLoopbackHTTP {
		return false, fmt.Errorf("%w: %s is http to the loopback address %s; use https, or pass -%s "+
			"(or %s=1) to accept it for development", ErrPlaintextLink, what, u.Hostname(),
			AllowLoopbackHTTPFlag, AllowLoopbackHTTPEnv)
	}
	return true, nil
}

// LinkWarning is the warning a service logs for a plaintext loopback link it
// accepted.
func LinkWarning(what string) string {
	return "PLAINTEXT LINK: " + what + " is plain http to a loopback address, accepted under -" +
		AllowLoopbackHTTPFlag + "; development only, never in production"
}

// IsLoopbackHost is true for localhost and for a loopback IP literal. A name
// other than localhost is not resolved: what it resolves to can change after
// the check.
func IsLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ErrRedirectOffOrigin is a redirect to another scheme, host or port.
var ErrRedirectOffOrigin = errors.New("tlsconf: a redirect to another scheme, host or port is refused")

// SameOriginRedirect is an http.Client CheckRedirect for Artio's own links. It
// follows a redirect only to the same scheme, host and port as the link the
// request started on, and refuses everything else: https to http is a
// downgrade, and https to another host would replay the request's custom
// headers (X-Vault-Token, which Go does not strip as it does Authorization)
// and, on a 307 or 308, its body to a host nobody configured. An endpoint
// changes by configuration, never by a Location header. It also stops after
// ten hops, as the default does.
func SameOriginRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("tlsconf: stopped after 10 redirects")
	}
	if len(via) == 0 || !SameOrigin(via[0].URL, req.URL) {
		return ErrRedirectOffOrigin
	}
	return nil
}

// SameOrigin is true when a and b have the same scheme, host and port, with
// the scheme's default port filled in and case ignored.
func SameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	as, bs := strings.ToLower(a.Scheme), strings.ToLower(b.Scheme)
	return as == bs && originHostPort(as, a) == originHostPort(bs, b)
}

func originHostPort(scheme string, u *url.URL) string {
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port := u.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return net.JoinHostPort(host, port)
}

// ErrSkipVerify is a TLS configuration that does not verify the peer.
var ErrSkipVerify = errors.New("tlsconf: a TLS configuration that skips certificate verification is refused")

// CheckClientTLS refuses a client TLS configuration, for one of Artio's own
// links, that does not verify the server: InsecureSkipVerify. Nil is accepted;
// it means the transport's default, which verifies against the system roots.
func CheckClientTLS(what string, cfg *tls.Config) error {
	if cfg != nil && cfg.InsecureSkipVerify {
		return fmt.Errorf("%w: %s; Artio's own links verify the chain and the host name", ErrSkipVerify, what)
	}
	return nil
}
