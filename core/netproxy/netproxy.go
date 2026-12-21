// Package netproxy is the one proxy rule every outbound HTTP(S) client in
// Custody uses.
//
// The rule: HTTPS_PROXY, HTTP_PROXY and NO_PROXY (or their lower-case forms)
// are honoured for every link, Artio's own (Vault, the custody services) and
// customer systems alike. TLS is end to end: an https destination is reached
// through an HTTP CONNECT tunnel and its certificate is verified against the
// destination's name with the client's own roots, never the proxy's.
//
// Some destinations are reached directly whatever the variables say, because
// they are host-local by definition — a proxy cannot reach them, and a token
// must not be handed to one on their behalf:
//
//   - loopback (localhost, 127.0.0.0/8, ::1);
//   - link-local addresses (169.254.0.0/16, fe80::/10), which is where cloud
//     instance metadata lives, plus the metadata names metadata.google.internal
//     and fd00:ec2::254;
//   - the in-cluster Kubernetes API: KUBERNETES_SERVICE_HOST and the
//     kubernetes.default.svc names.
//
// A malformed proxy value is refused, naming the variable, rather than being
// ignored at request time. A proxy in use is announced once per process with
// its credentials redacted, and that redacted value is what callers record.
package netproxy

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
)

// The variables read, upper case first, as Go's own http.ProxyFromEnvironment
// reads them.
const (
	HTTPSProxyEnv = "HTTPS_PROXY"
	HTTPProxyEnv  = "HTTP_PROXY"
	NoProxyEnv    = "NO_PROXY"
)

// AlwaysDirectSummary names, for log lines and docs, what is never proxied.
const AlwaysDirectSummary = "loopback, link-local and cloud metadata (169.254.0.0/16, fe80::/10, " +
	"metadata.google.internal, fd00:ec2::254), the in-cluster Kubernetes API"

// Config is the proxy configuration read from the environment.
type Config struct {
	https, http *url.URL
	httpsVar    string
	httpVar     string
	noProxyRaw  string
	noProxyAll  bool
	noProxy     []matcher
	k8sHost     string
}

// Load reads the proxy variables. A value that is set but is not a usable
// proxy URL is an error that names the variable.
func Load() (*Config, error) {
	c := &Config{}
	var err error
	if c.https, c.httpsVar, err = proxyVar(HTTPSProxyEnv); err != nil {
		return nil, err
	}
	if c.http, c.httpVar, err = proxyVar(HTTPProxyEnv); err != nil {
		return nil, err
	}
	name, raw := getenv(NoProxyEnv)
	c.noProxyRaw = raw
	if err := c.parseNoProxy(name, raw); err != nil {
		return nil, err
	}
	c.k8sHost = strings.ToLower(strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")))
	return c, nil
}

// Proxied reports whether any proxy is configured.
func (c *Config) Proxied() bool { return c.https != nil || c.http != nil }

// Redacted is the proxy as it may be logged and recorded: scheme, host and
// port, with any credentials replaced by "REDACTED". When both an HTTPS and
// an HTTP proxy are set and differ, both are given. Empty when no proxy is
// configured.
func (c *Config) Redacted() string {
	switch {
	case c.https == nil && c.http == nil:
		return ""
	case c.http == nil:
		return Redact(c.https)
	case c.https == nil:
		return Redact(c.http)
	}
	hs, h := Redact(c.https), Redact(c.http)
	if hs == h {
		return hs
	}
	return "https:" + hs + " http:" + h
}

// NoProxy is the NO_PROXY value as given.
func (c *Config) NoProxy() string { return c.noProxyRaw }

// Redact renders a proxy URL with no credentials in it.
func Redact(u *url.URL) string {
	if u == nil {
		return ""
	}
	s := u.Scheme + "://"
	if u.User != nil {
		s += "REDACTED@"
	}
	return s + u.Host
}

// ProxyFunc is the http.Transport.Proxy for this configuration.
func (c *Config) ProxyFunc() func(*http.Request) (*url.URL, error) {
	return func(req *http.Request) (*url.URL, error) {
		return c.ProxyFor(req.URL), nil
	}
}

// ProxyFor is the proxy a request to u goes through, or nil for direct.
func (c *Config) ProxyFor(u *url.URL) *url.URL {
	if u == nil {
		return nil
	}
	var p *url.URL
	switch u.Scheme {
	case "https", "wss":
		p = c.https
	case "http", "ws":
		p = c.http
	}
	if p == nil {
		return nil
	}
	host := normHost(u.Hostname())
	if c.alwaysDirect(host) || c.bypassed(host, portOf(u)) {
		return nil
	}
	return p
}

// AlwaysDirect reports whether host is one this package never proxies.
func AlwaysDirect(host string) bool {
	return (&Config{k8sHost: strings.ToLower(strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")))}).
		alwaysDirect(normHost(host))
}

var metadataIPv6 = net.ParseIP("fd00:ec2::254")

func (c *Config) alwaysDirect(host string) bool {
	switch host {
	case "localhost", "metadata.google.internal",
		"kubernetes.default", "kubernetes.default.svc", "kubernetes.default.svc.cluster.local":
		return true
	}
	if strings.HasSuffix(host, ".localhost") {
		return true
	}
	if c.k8sHost != "" && host == normHost(c.k8sHost) {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.Equal(metadataIPv6)
	}
	return false
}

func (c *Config) bypassed(host, port string) bool {
	if c.noProxyAll {
		return true
	}
	ip := net.ParseIP(host)
	for _, m := range c.noProxy {
		if m.match(host, port, ip) {
			return true
		}
	}
	return false
}

// matcher is one NO_PROXY entry, with the semantics of Go's
// golang.org/x/net/http/httpproxy: an IP or CIDR matches addresses; a name
// matches itself and its subdomains, a leading "." (or "*.") only
// subdomains; an optional :port restricts a name to that port.
type matcher struct {
	ipnet     *net.IPNet
	ip        net.IP
	suffix    string // ".example.com"
	matchHost bool   // also match "example.com" itself
	port      string
}

func (m matcher) match(host, port string, ip net.IP) bool {
	switch {
	case m.ipnet != nil:
		return ip != nil && m.ipnet.Contains(ip)
	case m.ip != nil:
		return ip != nil && m.ip.Equal(ip)
	}
	if m.port != "" && m.port != port {
		return false
	}
	return strings.HasSuffix(host, m.suffix) || (m.matchHost && host == m.suffix[1:])
}

func (c *Config) parseNoProxy(name, raw string) error {
	for _, p := range strings.Split(raw, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if p == "*" {
			c.noProxyAll = true
			continue
		}
		if _, n, err := net.ParseCIDR(p); err == nil {
			c.noProxy = append(c.noProxy, matcher{ipnet: n})
			continue
		}
		if ip := net.ParseIP(strings.Trim(p, "[]")); ip != nil {
			c.noProxy = append(c.noProxy, matcher{ip: ip})
			continue
		}
		host, port := p, ""
		if h, pt, err := net.SplitHostPort(p); err == nil {
			if ip := net.ParseIP(h); ip != nil {
				c.noProxy = append(c.noProxy, matcher{ip: ip})
				continue
			}
			host, port = h, pt
		}
		host = strings.TrimPrefix(normHost(host), "*")
		if host == "" || host == "." {
			return fmt.Errorf("netproxy: %s has an empty entry where a host was expected", name)
		}
		m := matcher{port: port}
		if host[0] != '.' {
			m.matchHost = true
			host = "." + host
		}
		m.suffix = host
		c.noProxy = append(c.noProxy, m)
	}
	return nil
}

// proxyVar reads one proxy variable (upper case first) and validates it.
func proxyVar(upper string) (*url.URL, string, error) {
	name, raw := getenv(upper)
	if raw == "" {
		return nil, name, nil
	}
	u, reason := parseProxy(raw)
	if reason != "" {
		// The value is not echoed: it may carry a password.
		return nil, name, fmt.Errorf("netproxy: %s is not a usable proxy URL (%s); set it to "+
			"http://host:port (credentials, if any, as http://user:password@host:port) or unset it", name, reason)
	}
	return u, name, nil
}

func parseProxy(raw string) (*url.URL, string) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		if strings.Contains(raw, "://") {
			return nil, "it does not parse as a URL"
		}
		// A bare host:port is taken as http://host:port, as Go and curl do.
		if u, err = url.Parse("http://" + raw); err != nil {
			return nil, "it does not parse as a URL"
		}
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, "scheme " + strconv.Quote(u.Scheme) + " is not http, https or socks5"
	}
	if u.Hostname() == "" {
		return nil, "it names no host"
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return nil, "the port is not a number from 1 to 65535"
		}
	}
	if u.Path != "" && u.Path != "/" {
		return nil, "a proxy URL has no path"
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, "a proxy URL has no query or fragment"
	}
	return u, ""
}

func getenv(upper string) (name, value string) {
	if v := strings.TrimSpace(os.Getenv(upper)); v != "" {
		return upper, v
	}
	lower := strings.ToLower(upper)
	return lower, strings.TrimSpace(os.Getenv(lower))
}

func normHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

func portOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch u.Scheme {
	case "https", "wss":
		return "443"
	case "http", "ws":
		return "80"
	}
	return ""
}

// Func is the Proxy every hand-built http.Transport in Custody sets. It reads
// the environment now, refuses a malformed proxy, and announces a proxy in
// use (once per process) on the default logger if Startup has not already.
func Func() (func(*http.Request) (*url.URL, error), error) {
	c, err := Load()
	if err != nil {
		return nil, err
	}
	announce(slog.Default(), c)
	return c.ProxyFunc(), nil
}

// Transport is http.DefaultTransport's settings with Proxy set to Func.
func Transport() (*http.Transport, error) {
	p, err := Func()
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = p
	return tr, nil
}

// Startup is what each binary calls before it opens any connection: it
// refuses a malformed proxy variable, and logs the proxy configuration once
// for the process — a warning naming the redacted proxy when one is in use,
// and an info line with proxy=null when none is, so the startup log always
// records which it was. It returns the redacted proxy ("" for none).
func Startup(log *slog.Logger) (string, error) {
	c, err := Load()
	if err != nil {
		return "", err
	}
	announce(log, c)
	return c.Redacted(), nil
}

var (
	announceMu   sync.Mutex
	announceDone bool
)

func announce(log *slog.Logger, c *Config) {
	announceMu.Lock()
	defer announceMu.Unlock()
	if announceDone {
		return
	}
	announceDone = true
	if log == nil {
		log = slog.Default()
	}
	if !c.Proxied() {
		log.Info("outbound proxy: none; outbound HTTP(S) connects directly", "proxy", nil)
		return
	}
	log.Warn("outbound HTTP(S) goes through a proxy: the address actually connected to is chosen by the proxy, "+
		"not by Artio. TLS is end to end and verified against each destination, never the proxy",
		"proxy", c.Redacted(),
		"no_proxy", c.NoProxy(),
		"always_direct", AlwaysDirectSummary)
}
