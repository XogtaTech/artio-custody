package fileio

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
)

// The file commands send card numbers to, and receive sealed exports from,
// Artio's own services. Their -endpoint is therefore held to the rule
// core/tlsconf applies to every Artio link: https, with the chain and the host
// name verified; plain http only to a loopback address, for development, under
// -allow-loopback-http or ARTIO_ALLOW_LOOPBACK_HTTP=1, and warned about. It is
// reimplemented here for the reason credential.go gives: these binaries import
// only fileio and the standard library.

// These names match core/tlsconf and Artio Keyring.
const (
	AllowLoopbackHTTPEnv   = "ARTIO_ALLOW_LOOPBACK_HTTP"
	AllowLoopbackHTTPFlag  = "allow-loopback-http"
	AllowLoopbackHTTPUsage = "development only: accept plain http to a loopback address (127.0.0.0/8, ::1, " +
		"localhost) for -endpoint, with a warning (or " + AllowLoopbackHTTPEnv + "=1). " +
		"http to any other host is refused regardless"
)

// ErrPlaintextEndpoint is wrapped by every refusal of an http endpoint.
var ErrPlaintextEndpoint = errors.New("fileio: plaintext endpoint refused")

// LoopbackHTTPAllowed is the flag, or else the environment variable; a value
// of the variable that is not a boolean is refused.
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
		return false, fmt.Errorf("%s=%q is not a boolean (use 1 or 0)", AllowLoopbackHTTPEnv, v)
	}
	return b, nil
}

// CheckEndpoint validates -endpoint. It returns true for an accepted
// plaintext loopback endpoint, which the caller warns about.
func CheckEndpoint(raw string, allowLoopbackHTTP bool) (plaintext bool, err error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false, fmt.Errorf("-endpoint is not a URL: %w", err)
	}
	if u.Hostname() == "" {
		return false, fmt.Errorf("-endpoint %q names no host", raw)
	}
	if u.User != nil {
		return false, errors.New("-endpoint carries credentials in the URL; use -credential-file")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return false, nil
	case "http":
	default:
		return false, fmt.Errorf("-endpoint scheme %q is not https", u.Scheme)
	}
	if !isLoopbackHost(u.Hostname()) {
		return false, fmt.Errorf("%w: -endpoint is http to %s; use https with -ca-cert (plain http is "+
			"accepted only to a loopback address, for development, with -%s)",
			ErrPlaintextEndpoint, u.Hostname(), AllowLoopbackHTTPFlag)
	}
	if !allowLoopbackHTTP {
		return false, fmt.Errorf("%w: -endpoint is http to the loopback address %s; use https, or pass -%s "+
			"(or %s=1) for development", ErrPlaintextEndpoint, u.Hostname(), AllowLoopbackHTTPFlag, AllowLoopbackHTTPEnv)
	}
	return true, nil
}

// PlaintextWarning is what a command prints for an accepted plaintext
// endpoint.
const PlaintextWarning = "PLAINTEXT LINK: -endpoint is plain http to a loopback address, accepted under -" +
	AllowLoopbackHTTPFlag + "; development only, never in production"

func isLoopbackHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
