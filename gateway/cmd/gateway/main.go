// Command gateway runs the single network entry point.
//
// Unlike hmacsvc and vaultsvc, this process applies no memory hygiene and
// fetches no keys — because it holds none. Section 13 is explicit twice over
// that the gateway holds no key material, and the startup sequence here is
// short precisely because there is nothing sensitive to protect: TLS, a
// principal table, two upstream addresses.
//
// If this file ever grows a key fetch, the architecture has been broken. A
// service handling both directions needs k_index and the DEK, and a single
// compromise then yields the mappings and vault decryption together.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/xogtatech/artio-custody/core/netproxy"
	"github.com/xogtatech/artio-custody/core/tlsconf"
	"github.com/xogtatech/artio-custody/gateway"
	"github.com/xogtatech/artio-custody/gateway/reveal"
	"github.com/xogtatech/artio-ingest/artio-obs"
)

// version is set at link time, as the estate release does:
//
//	-ldflags "-X main.version=1.3.0.1.0.0.0-1"
//
// In a platform release it is this repository's full version,
// <semver>.<platform>.<service pack>-<build>; a build any other way says dev.
var version = "dev"

func main() {
	if err := run(); err != nil {
		slog.Error("gateway failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		addr = flag.String("addr", ":8443", "listen address")

		certFile = flag.String("tls-cert", "", "server certificate")
		keyFile  = flag.String("tls-key", "", "server private key")
		clientCA = flag.String("client-ca", "",
			"CA bundle for mTLS; when set, a client certificate is required")

		tokenizeUpstream = flag.String("tokenize-upstream", "",
			"tokenize service base URL, https (plain http only to a loopback address under -"+
				tlsconf.AllowLoopbackHTTPFlag+")")
		vaultUpstream = flag.String("vault-upstream", "",
			"vault service base URL, https (plain http only to a loopback address under -"+
				tlsconf.AllowLoopbackHTTPFlag+")")
		allowLoopbackHTTP = flag.Bool(tlsconf.AllowLoopbackHTTPFlag, false, tlsconf.AllowLoopbackHTTPUsage)

		upstreamCA = flag.String("upstream-ca", "",
			"CA the gateway verifies its two backends against. Required: the "+
				"upstreams are https unless both are loopback under -allow-loopback-http")
		upstreamCert = flag.String("upstream-client-cert", "",
			"certificate the gateway presents to its backends")
		upstreamKey    = flag.String("upstream-client-key", "", "private key for -upstream-client-cert")
		principalsFile = flag.String("principals", "", "JSON file mapping credential to principal")
		upstreamCreds  = flag.String("upstream-credentials", "",
			"JSON file with the gateway's own credentials for each upstream")

		tokenizeFloor = flag.Duration("tokenize-floor", 100*time.Millisecond,
			"fixed-floor response time for the creating endpoint (design section 6)")
		upstreamTimeout = flag.Duration("upstream-timeout", 30*time.Second,
			"timeout for a call to a backend")

		devAllowPlaintext = flag.Bool("dev-allow-plaintext", false,
			"serve without TLS — development only, never in production")
		logLevel  = flag.String("log-level", "", "debug, info, warn or error (default info, or LOG_LEVEL)")
		logFormat = flag.String("log-format", "", "json or text (default json, or LOG_FORMAT)")
		adminAddr = flag.String("admin-addr", "",
			"listener for /metrics, /live and /ready; empty disables it (or ADMIN_ADDR). "+
				"Bind it to the pod network, never to the interface callers use")
		revealPolicy = flag.String("reveal-policy", "",
			"reveal policy (trusted identity issuers and grants, JSON); routes POST /v1/reveal/detokenize, "+
				"/v1/reveal/check and /v1/reveal/export. Empty leaves them off")
		revealAudience = flag.String("reveal-audience", "artio-custody",
			"the audience identity tokens must name for this gateway")
		revealBatch = flag.Int("reveal-upstream-batch", gateway.DefaultRevealUpstreamBatch,
			"tokens per vaultsvc fetch on the reveal route; at most the gateway principal's ceiling there")
		revealConc = flag.Int("reveal-upstream-concurrency", gateway.DefaultRevealUpstreamConcurrency,
			"vaultsvc fetches in flight for one reveal request")
	)
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("tok-gateway", version)
		return nil
	}

	rt := obs.NewRuntime(obs.RuntimeConfig{
		Service: "gateway", LogLevel: *logLevel, LogFormat: *logFormat, AdminAddr: *adminAddr,
	})
	log := rt.Log
	slog.SetDefault(log)
	// Before any connection: a malformed HTTPS_PROXY is refused, and the
	// startup log records the proxy in use (redacted) or proxy=null.
	if _, err := netproxy.Startup(log); err != nil {
		return err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		rt.Shutdown(ctx)
	}()

	if *tokenizeFloor <= 0 && !*devAllowPlaintext {
		// Residual risk 3 is mitigated by this and nothing else on the
		// creating endpoint.
		return errors.New("refusing to start: -tokenize-floor is zero, " +
			"which removes the timing-oracle mitigation on /tokenize (residual risk 3)")
	}

	auth, err := loadPrincipals(*principalsFile)
	if err != nil {
		return err
	}
	tokenizeCred, vaultCred, err := loadUpstreamCredentials(*upstreamCreds)
	if err != nil {
		return err
	}

	loopbackHTTP, err := tlsconf.LoopbackHTTPAllowed(*allowLoopbackHTTP)
	if err != nil {
		return err
	}
	upstreamTLS, err := upstreamTLSConfig(*tokenizeUpstream, *vaultUpstream, *upstreamCA, *upstreamCert, *upstreamKey, loopbackHTTP)
	if err != nil {
		return err
	}

	var policy *reveal.Policy
	if *revealPolicy != "" {
		// Every grant on this route is a detokenize grant, so it carries what
		// api:detokenize requires: CDE attestation and a rate.
		policy, err = reveal.Load(*revealPolicy, reveal.Options{
			Audience: *revealAudience, RequireCDE: true, RequireRate: true,
		})
		if err != nil {
			return err
		}
		log.Info("reveal policy loaded", "grants", policy.Grants(), "audience", *revealAudience,
			"bulk_above", policy.BulkAbove())
	}

	gw, err := gateway.New(gateway.Config{
		Reveal:                    policy,
		RevealUpstreamBatch:       *revealBatch,
		RevealUpstreamConcurrency: *revealConc,
		TokenizeUpstream:          *tokenizeUpstream,
		VaultUpstream:             *vaultUpstream,
		TokenizeCredential:        tokenizeCred,
		VaultCredential:           vaultCred,
		TokenizeFloor:             *tokenizeFloor,
		UpstreamTimeout:           *upstreamTimeout,
		UpstreamTLS:               upstreamTLS,
		AllowLoopbackHTTP:         loopbackHTTP,
		Logger:                    log,
		Metrics:                   rt.Metrics,
		Tracer:                    rt.Tracer,
	}, auth, gateway.NewSlogAuditor(log))
	if err != nil {
		return err
	}
	rt.Ready = gw.Readiness()
	if err := rt.ServeAdmin(); err != nil {
		return fmt.Errorf("admin listener: %w", err)
	}

	srv := &http.Server{
		Addr:              *addr,
		Handler:           gw.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		// Generous, because the fixed floor deliberately holds a response
		// before releasing it.
		WriteTimeout: 120 * time.Second,
		IdleTimeout:  60 * time.Second,
		ErrorLog:     slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}

	serveTLS := *certFile != "" && *keyFile != ""
	if !serveTLS && !*devAllowPlaintext {
		return errors.New("refusing to start without TLS: pass -tls-cert and -tls-key, " +
			"or -dev-allow-plaintext for local development only")
	}
	if serveTLS {
		tlsCfg, err := buildTLS(*clientCA)
		if err != nil {
			return err
		}
		srv.TLSConfig = tlsCfg
	}

	// Rate-limit buckets accumulate one entry per principal that has ever
	// called. Eviction keeps that bounded without a background timer per
	// principal.
	stopEvict := make(chan struct{})
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if n := gw.EvictIdleLimiters(time.Hour); n > 0 {
					log.Debug("evicted idle rate limiters", "count", n)
				}
			case <-stopEvict:
				return
			}
		}
	}()
	defer close(stopEvict)

	log.Info("gateway listening",
		"addr", *addr,
		"tls", serveTLS,
		"mtls", *clientCA != "",
		"tokenize_floor", *tokenizeFloor,
		"tokenize_upstream", *tokenizeUpstream,
		"vault_upstream", *vaultUpstream)
	if !serveTLS {
		log.Warn("serving without TLS — development only; " +
			"this is the single entry point to the CDE")
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	errCh := make(chan error, 1)
	go func() {
		var err error
		if serveTLS {
			err = srv.ListenAndServeTLS(*certFile, *keyFile)
		} else {
			err = srv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case sig := <-stop:
		log.Info("shutting down", "signal", sig.String())
	case err := <-errCh:
		return err
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

// buildTLS configures TLS 1.3 as a floor, with optional client certificates.
func buildTLS(clientCA string) (*tls.Config, error) {
	cfg := &tls.Config{
		// PCI DSS requires TLS 1.2 or better. The floor is 1.3 because that is
		// where Go negotiates the hybrid post-quantum key exchange
		// (X25519MLKEM768); a card number sent over a 1.2 session could be
		// recorded now and decrypted later.
		MinVersion: tls.VersionTLS13,
	}
	if clientCA == "" {
		return cfg, nil
	}

	pem, err := os.ReadFile(clientCA) // #nosec G304 -- -client-ca, the CA bundle the operator names for client certificates
	if err != nil {
		return nil, fmt.Errorf("reading client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("client CA %s contains no usable certificates", clientCA)
	}
	cfg.ClientCAs = pool
	cfg.ClientAuth = tls.RequireAndVerifyClientCert
	return cfg, nil
}

func loadPrincipals(path string) (gateway.Authenticator, error) {
	if path == "" {
		return nil, errors.New("no principals configured: pass -principals")
	}
	table, err := readJSONFile[map[string]gateway.Principal](path)
	if err != nil {
		return nil, err
	}
	return gateway.NewStaticAuthenticator(table)
}

type upstreamCredentials struct {
	Tokenize string `json:"tokenize"`
	Vault    string `json:"vault"`
}

func loadUpstreamCredentials(path string) (string, string, error) {
	if path == "" {
		return "", "", errors.New("no upstream credentials configured: pass -upstream-credentials")
	}
	creds, err := readJSONFile[upstreamCredentials](path)
	if err != nil {
		return "", "", err
	}
	if creds.Tokenize == "" || creds.Vault == "" {
		return "", "", errors.New("upstream credentials must include both tokenize and vault")
	}
	return creds.Tokenize, creds.Vault, nil
}

// readJSONFile reads a credential-bearing file, refusing loose permissions.
//
// A credential on a command line is visible in the process table to anything on
// the host; a credential in a world-readable file is barely better.
func readJSONFile[T any](path string) (T, error) {
	var zero T

	fi, err := os.Stat(path)
	if err != nil {
		return zero, fmt.Errorf("reading %s: %w", path, err)
	}
	if mode := fi.Mode().Perm(); mode&0o077 != 0 {
		return zero, fmt.Errorf("%s is mode %#o; it holds credentials and must not be "+
			"group or world readable", path, mode)
	}

	raw, err := os.ReadFile(path) // #nosec G304 -- the principals or upstream-credential file named by the gateway's flags; the mode check above refuses a group- or world-readable file
	if err != nil {
		return zero, fmt.Errorf("reading %s: %w", path, err)
	}
	defer clear(raw)

	// Strict: a misspelt key is an error naming it, never a setting
	// silently left at its zero value.
	var out T
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&out); err != nil {
		return zero, fmt.Errorf("parsing %s: %w", path, err)
	}
	if dec.More() {
		return zero, fmt.Errorf("parsing %s: trailing data after the JSON document", path)
	}
	return out, nil
}

// upstreamTLSConfig is how the gateway reaches its backends, or nil when both
// are plaintext, which tlsconf.CheckLink allows only to a loopback address
// under -allow-loopback-http: the upstreams carry card numbers.
//
// Mixing the two is refused. A gateway that speaks TLS to the vault and
// plaintext to the tokenize service protects the sealed card number and
// publishes the one that is still a card number.
func upstreamTLSConfig(tokenize, vault, ca, cert, key string, allowLoopbackHTTP bool) (*tls.Config, error) {
	tokPlain, err := tlsconf.CheckLink("-tokenize-upstream", tokenize, allowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	vaultPlain, err := tlsconf.CheckLink("-vault-upstream", vault, allowLoopbackHTTP)
	if err != nil {
		return nil, err
	}
	switch {
	case tokPlain != vaultPlain:
		return nil, fmt.Errorf("upstreams disagree about TLS: tokenize %q, vault %q", tokenize, vault)
	case tokPlain:
		if ca != "" || cert != "" || key != "" {
			return nil, errors.New("upstreams are plaintext, but upstream TLS flags were given")
		}
		return nil, nil
	case ca == "":
		return nil, errors.New("upstreams are https, so -upstream-ca is required")
	}
	return tlsconf.Client(ca, cert, key)
}
