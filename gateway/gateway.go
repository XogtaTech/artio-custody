// Package gateway is the single network entry point to the CDE.
//
// Section 13:
//
//	A single network entry point is what makes segmentation provable rather
//	than merely asserted, and it puts every oracle control — per-caller limits,
//	fixed-floor padding on /tokenize, dual approval for bulk detokenize — in
//	one enforceable place.
//
// # It holds no key material
//
// The design is emphatic, in bold, twice. This process has neither k_index nor
// the DEK, and it must not acquire either:
//
//	One entry point must not become one service. A service handling both
//	directions needs k_index *and* the DEK, so a single compromise yields the
//	mappings and vault decryption together. Consolidate at the network layer;
//	keep separation at the service layer. The gateway holds no keys.
//
// This module does not import core/keys, core/index, core/gcmsiv or
// core/hygiene, and TestGatewayHoldsNoKeyMaterial walks the import graph to
// prove it stays that way. A gateway that gained a key would be the single
// compromise the whole architecture is arranged to prevent.
//
// # It is not the only ingress
//
// Section 13 is careful about this and so is the deployment: the workload is
// predominantly file-based, and files do not arrive through an API gateway.
// The input file landing zone is a second, equally real path into the CDE, and
// it needs the same treatment — authenticated drop, restricted source, audited.
// Closing everything except this gateway either breaks the file path or turns
// it into an undocumented second ingress, which is precisely what a
// segmentation test is built to find.
package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/xogtatech/artio-custody/core/netproxy"
	"github.com/xogtatech/artio-custody/core/tlsconf"
	"github.com/xogtatech/artio-custody/gateway/reveal"
	"github.com/xogtatech/artio-ingest/artio-obs"
	"github.com/xogtatech/artio-ingest/artio-obs/metrics"
	"github.com/xogtatech/artio-ingest/artio-obs/reqid"
	"github.com/xogtatech/artio-ingest/artio-obs/trace"
)

// MaxRequestBytes bounds a request body.
const MaxRequestBytes = 8 << 20

// Config parameterises the gateway.
type Config struct {
	// TokenizeUpstream is the tokenize service's base URL. It holds k_index.
	TokenizeUpstream string

	// VaultUpstream is the vault service's base URL. It holds the DEK.
	VaultUpstream string

	// TokenizeCredential and VaultCredential authenticate the gateway to each
	// upstream. These are credentials, not key material — they authorise a
	// call, they do not decrypt anything.
	TokenizeCredential string
	VaultCredential    string

	// TokenizeFloor is the fixed-floor response time for the creating
	// endpoint. Section 6 gives around 100 ms. Zero disables padding, which is
	// only correct in tests.
	TokenizeFloor time.Duration

	// UpstreamTimeout bounds a call to a backend.
	UpstreamTimeout time.Duration

	// UpstreamTLS verifies the backends and presents the gateway's own
	// certificate to them. When the backends are on another host this is the
	// hop the card number travels on. Nil verifies an https upstream against
	// the system roots. A configuration with InsecureSkipVerify is refused.
	UpstreamTLS *tls.Config

	// AllowLoopbackHTTP accepts plain http upstreams when both are a loopback
	// address (127.0.0.0/8, ::1, localhost), for development, with a warning:
	// the -allow-loopback-http flag or ARTIO_ALLOW_LOOPBACK_HTTP=1, as
	// tlsconf.LoopbackHTTPAllowed resolves them. Without it, and to any other
	// host regardless, New refuses http. Upstream URLs carrying credentials
	// are refused too.
	AllowLoopbackHTTP bool

	Logger *slog.Logger

	// Metrics receives the gateway's counters; nil means metrics.Default.
	Metrics *metrics.Registry

	// Tracer starts a span per request and carries the trace to each
	// upstream. Nil is a no-op tracer that still propagates ids.
	Tracer *trace.Provider

	// Reveal is the reveal policy: trusted identity issuers and grants. Nil
	// leaves /v1/reveal/detokenize, /v1/reveal/check and /v1/reveal/export
	// unrouted.
	Reveal *reveal.Policy

	// RevealUpstreamBatch is how many tokens one vaultsvc fetch carries on the
	// reveal route; it must not exceed the gateway principal's ceiling there.
	// Zero is DefaultRevealUpstreamBatch.
	RevealUpstreamBatch int

	// RevealUpstreamConcurrency is how many of those fetches run at once for
	// one request. Zero is DefaultRevealUpstreamConcurrency.
	RevealUpstreamConcurrency int

	// RevealState keeps the reveal policy's grant counters. Nil keeps them
	// in vaultsvc's database through its /v1/reveal/state routes, with the
	// gateway's vault credential (which needs vault:reveal-state), so every
	// replica of the gateway shares them and a restart keeps them. Tests
	// pass a reveal.MemoryState.
	RevealState reveal.State
}

func (c *Config) setDefaults() error {
	if c.TokenizeUpstream == "" || c.VaultUpstream == "" {
		return errors.New("gateway: both upstreams must be configured")
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if err := c.checkUpstreams(); err != nil {
		return err
	}
	if c.UpstreamTimeout <= 0 {
		c.UpstreamTimeout = 30 * time.Second
	}
	if c.Metrics == nil {
		c.Metrics = metrics.Default
	}
	return nil
}

// checkUpstreams applies the own-link rule to both upstreams here, in the
// constructor, so every caller of New gets it and not only cmd/gateway: https
// with the chain and host name verified; plain http only to a loopback address
// under AllowLoopbackHTTP, with a warning; no credentials in the URL; no
// InsecureSkipVerify. Mixing the two is refused: a gateway that speaks TLS to
// the vault and plaintext to the tokenize service protects the sealed card
// number and publishes the one that is still a card number.
func (c *Config) checkUpstreams() error {
	tokPlain, err := tlsconf.CheckLink("the tokenize upstream", c.TokenizeUpstream, c.AllowLoopbackHTTP)
	if err != nil {
		return fmt.Errorf("gateway: %w", err)
	}
	vaultPlain, err := tlsconf.CheckLink("the vault upstream", c.VaultUpstream, c.AllowLoopbackHTTP)
	if err != nil {
		return fmt.Errorf("gateway: %w", err)
	}
	if tokPlain != vaultPlain {
		return fmt.Errorf("gateway: upstreams disagree about TLS: tokenize %q, vault %q",
			c.TokenizeUpstream, c.VaultUpstream)
	}
	if err := tlsconf.CheckClientTLS("the gateway's UpstreamTLS", c.UpstreamTLS); err != nil {
		return fmt.Errorf("gateway: %w", err)
	}
	if tokPlain {
		c.Logger.Warn(tlsconf.LinkWarning("the gateway's upstreams, which carry card numbers,"),
			"tokenize_upstream", c.TokenizeUpstream, "vault_upstream", c.VaultUpstream)
	}
	return nil
}

// UpstreamIdleConnsPerHost is how many connections to each backend the gateway
// keeps for reuse. The default transport allows two, which is a browser's
// number; this proxy talks to exactly two hosts under all of the estate's
// load, and at two idle connections it opens a socket per request and exhausts
// the ephemeral range. See vaultclient.IdleConnsPerHost for the failure that
// found this.
const UpstreamIdleConnsPerHost = 512

// upstreamTransport is the transport under the tracing one: the standard
// transport's timeouts, the estate's proxy rule (netproxy), a pool sized for
// a proxy rather than a browser, and the estate's TLS when it is configured.
func upstreamTransport(cfg *tls.Config) (*http.Transport, error) {
	tr, err := netproxy.Transport()
	if err != nil {
		return nil, fmt.Errorf("gateway: %w", err)
	}
	tr.MaxIdleConnsPerHost = UpstreamIdleConnsPerHost
	tr.MaxIdleConns = UpstreamIdleConnsPerHost * 2
	if cfg != nil {
		tr.TLSClientConfig = cfg
	}
	return tr, nil
}

// Gateway routes authenticated requests to the two backends.
type Gateway struct {
	cfg  Config
	auth Authenticator
	rate *rateLimiter
	http *http.Client
	// stream is http without the overall timeout, for the sealed export: a
	// bulk artifact takes as long as it takes, and the caller's context
	// bounds it.
	stream *http.Client
	log    *slog.Logger
	audit  Auditor
	m      *gatewayMetrics
}

// AuditEvent is one request. It never carries a PAN.
//
// Section 13 puts audit at the gateway because this is the one place every API
// caller passes through. Row counts are recorded because section 7 needs them:
// a 10M-row job and a 100-row job are different problems, and the audit is
// where that difference becomes visible.
type AuditEvent struct {
	Time       time.Time
	Principal  string
	Capability Capability
	Path       string
	Rows       int
	Status     int
	Duration   time.Duration
	Remote     string
	Err        string

	// RequestID joins this line to the backend's own audit of the same
	// request. Without it the vault records principal=gateway and there is no
	// reliable way to attribute a decryption to the application that asked.
	RequestID string
}

// Auditor records requests.
type Auditor interface {
	Record(ctx context.Context, ev AuditEvent)
}

type slogAuditor struct{ log *slog.Logger }

// NewSlogAuditor returns an Auditor backed by a structured logger.
func NewSlogAuditor(log *slog.Logger) Auditor { return slogAuditor{log: log} }

func (a slogAuditor) Record(ctx context.Context, ev AuditEvent) {
	level := slog.LevelInfo
	if ev.Status >= 400 {
		level = slog.LevelWarn
	}
	a.log.LogAttrs(ctx, level, "api request",
		slog.String("principal", ev.Principal),
		slog.String("capability", string(ev.Capability)),
		slog.String("path", ev.Path),
		slog.Int("rows", ev.Rows),
		slog.Int("status", ev.Status),
		slog.Duration("duration", ev.Duration),
		slog.String("remote", ev.Remote),
		slog.String("request_id", ev.RequestID),
		slog.String("error", ev.Err))
}

// New builds a Gateway.
func New(cfg Config, auth Authenticator, audit Auditor) (*Gateway, error) {
	if err := cfg.setDefaults(); err != nil {
		return nil, err
	}
	if auth == nil {
		return nil, errors.New("gateway: an authenticator is required")
	}
	if audit == nil {
		audit = NewSlogAuditor(cfg.Logger)
	}
	// Upstream redirects must not replay PANs or credentials outside the
	// configured backend, even to another port on the same host.
	noRedirect := func(*http.Request, []*http.Request) error {
		return errors.New("gateway: upstream redirects are not permitted")
	}
	// Every upstream call is a client span in the caller's trace and carries
	// traceparent, so one trace spans gateway and backend the way the request
	// id already joins their audits.
	upstream, err := upstreamTransport(cfg.UpstreamTLS)
	if err != nil {
		return nil, err
	}
	transport := trace.Transport(cfg.Tracer, upstream)
	g := &Gateway{
		cfg:  cfg,
		auth: auth,
		rate: newRateLimiter(),
		http: &http.Client{
			Timeout:       cfg.UpstreamTimeout,
			CheckRedirect: noRedirect,
			Transport:     transport,
		},
		stream: &http.Client{CheckRedirect: noRedirect, Transport: transport},
		log:    cfg.Logger,
		audit:  audit,
		m:      newGatewayMetrics(cfg.Metrics),
	}
	if cfg.Reveal != nil {
		st := cfg.RevealState
		if st == nil {
			st = &vaultRevealState{g: g}
		}
		cfg.Reveal.UseState(st)
	}
	return g, nil
}

// Routes returns the mux with the timing floor applied where it belongs.
func (g *Gateway) Routes() *http.ServeMux {
	mux := http.NewServeMux()

	// /lookup is not padded. It cannot create, so there is no
	// create-versus-resolve gap to hide; section 6 gives it full speed
	// deliberately.
	mux.Handle("POST /v1/lookup", http.HandlerFunc(g.handleLookup))

	// /tokenize is. This is the oracle in residual risk 3, and the floor is
	// the mitigation.
	mux.Handle("POST /v1/tokenize",
		FixedFloor(g.cfg.TokenizeFloor, g.log, http.HandlerFunc(g.handleTokenize)))

	// Bulk ingestion. Not padded: see CapBatchTokenize. This is the route a
	// source system uses to load a file, and it reaches the tokenize service's
	// own bulk endpoint, which runs a whole batch through the engine instead of
	// feeding it to the interactive micro-batcher one call at a time.
	mux.Handle("POST /v1/batch/tokenize", http.HandlerFunc(g.handleBatchTokenize))

	mux.Handle("POST /v1/detokenize", http.HandlerFunc(g.handleDetokenize))
	mux.Handle("POST /v1/attributes", http.HandlerFunc(g.handleAttributes))

	// Authorised reads for engines: a workload identity and a grant, not a
	// static credential. Routed only when a reveal policy is loaded.
	if g.cfg.Reveal != nil {
		mux.Handle("POST /v1/reveal/detokenize", http.HandlerFunc(g.handleReveal))
		mux.Handle("POST /v1/reveal/check", http.HandlerFunc(g.handleRevealCheck))
		mux.Handle("POST /v1/reveal/export", http.HandlerFunc(g.handleRevealExport))
	}
	mux.HandleFunc("GET /health", g.handleHealth)

	// Every route gets a request id, attached to the context and echoed to the
	// caller, plus a server span and the request metrics. Wrapping the whole
	// mux rather than each handler means a route added later cannot forget
	// any of them.
	wrapped := http.NewServeMux()
	wrapped.Handle("/", obs.Middleware(mux, obs.Options{
		Metrics:   metrics.NewHTTP(g.cfg.Metrics),
		Tracer:    g.cfg.Tracer,
		RequestID: true,
	}))
	return wrapped
}

type panRequest struct {
	PANs []string `json:"pans"`
}

type tokenRequest struct {
	Tokens []string `json:"tokens"`
}

type attributesRequest struct {
	Tokens     []string `json:"tokens"`
	IncludeBIN bool     `json:"include_bin"`
	BINLength  int      `json:"bin_length"`
}

func (g *Gateway) handleLookup(w http.ResponseWriter, r *http.Request) {
	g.proxyPANs(w, r, CapLookup, g.cfg.TokenizeUpstream+"/v1/lookup", g.cfg.TokenizeCredential)
}

func (g *Gateway) handleTokenize(w http.ResponseWriter, r *http.Request) {
	g.proxyPANs(w, r, CapTokenize, g.cfg.TokenizeUpstream+"/v1/tokenize", g.cfg.TokenizeCredential)
}

// handleBatchTokenize is the ingestion route: whole batches, no floor.
func (g *Gateway) handleBatchTokenize(w http.ResponseWriter, r *http.Request) {
	g.proxyPANs(w, r, CapBatchTokenize, g.cfg.TokenizeUpstream+"/v1/batch/tokenize", g.cfg.TokenizeCredential)
}

// proxyPANs handles the two PAN-bearing inbound routes.
func (g *Gateway) proxyPANs(w http.ResponseWriter, r *http.Request, cap Capability, upstream, credential string) {
	start := time.Now()

	principal, body, ok := g.authenticate(w, r, start, cap)
	if !ok {
		return
	}

	var req panRequest
	if err := json.Unmarshal(body, &req); err != nil {
		// The body holds PANs. Neither the response nor the log may echo it.
		g.finish(r, start, principal, cap, http.StatusBadRequest, 0, "malformed body")
		g.fail(w, http.StatusBadRequest, "malformed request body")
		return
	}
	rows := len(req.PANs)

	if err := principal.Authorize(cap, rows); err != nil {
		g.denied(w, r, start, principal, cap, rows, err)
		return
	}

	// Rate limiting charges per PAN, not per request. Tokenizing 500 PANs in
	// one call is 500 chances to learn something.
	if !g.enforceRate(w, r, start, principal, cap, rows) {
		return
	}

	status := g.forward(w, r, upstream, credential, body)
	g.finish(r, start, principal, cap, status, rows, "")
}

// enforceRate charges rows against the caller's budget, per row, and writes the
// 429 itself when the budget is spent. It returns false when the request must
// stop.
//
// Every caller-facing path runs through this, not just the creating one. The
// dictionary-oracle risk (residual risk 4) is about tokenize, but residual risk
// 5 — a compromised legitimate caller pulling live PANs through detokenize — is
// "realistically where a breach happens", and a per-request row ceiling bounds
// one request, not the rate of them. A principal with no configured rate passes
// through, but the authenticator refuses to register a tokenize or detokenize
// grant without one, so on those paths this always bites.
func (g *Gateway) enforceRate(w http.ResponseWriter, r *http.Request, start time.Time, p Principal, cap Capability, rows int) bool {
	ok, retry := g.rate.allow(p, rows)
	if ok {
		return true
	}
	if retry > 0 {
		w.Header().Set("Retry-After", fmt.Sprintf("%.0f", retry.Seconds()+0.5))
	}
	g.finish(r, start, p, cap, http.StatusTooManyRequests, rows, "rate limited")
	g.fail(w, http.StatusTooManyRequests, "rate limit exceeded")
	return false
}

func (g *Gateway) handleDetokenize(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	principal, body, ok := g.authenticate(w, r, start, CapDetokenize)
	if !ok {
		return
	}

	var req tokenRequest
	if err := json.Unmarshal(body, &req); err != nil {
		g.finish(r, start, principal, CapDetokenize, http.StatusBadRequest, 0, "malformed body")
		g.fail(w, http.StatusBadRequest, "malformed request body")
		return
	}
	rows := len(req.Tokens)

	if err := principal.Authorize(CapDetokenize, rows); err != nil {
		g.denied(w, r, start, principal, CapDetokenize, rows, err)
		return
	}

	// Charged per token: N tokens in one call is N live PANs recovered. This is
	// the path residual risk 5 is about, so it is rate-limited like tokenize.
	if !g.enforceRate(w, r, start, principal, CapDetokenize, rows) {
		return
	}

	// The response to this is a list of live card numbers, and section 7 is
	// direct that this artifact is where a breach realistically happens. The
	// row ceiling above is what keeps this to the point-lookup case; bulk
	// export is a separate path — vaultsvc's /v1/export, HPKE-sealed to the
	// recipient — which this gateway deliberately does not route.
	status := g.forward(w, r, g.cfg.VaultUpstream+"/v1/fetch", g.cfg.VaultCredential, body)
	g.finish(r, start, principal, CapDetokenize, status, rows, "")
}

func (g *Gateway) handleAttributes(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	principal, body, ok := g.authenticate(w, r, start, CapAttributes)
	if !ok {
		return
	}

	var req attributesRequest
	if err := json.Unmarshal(body, &req); err != nil {
		g.finish(r, start, principal, CapAttributes, http.StatusBadRequest, 0, "malformed body")
		g.fail(w, http.StatusBadRequest, "malformed request body")
		return
	}
	rows := len(req.Tokens)

	if err := principal.Authorize(CapAttributes, rows); err != nil {
		g.denied(w, r, start, principal, CapAttributes, rows, err)
		return
	}
	if req.IncludeBIN {
		if err := principal.Authorize(CapAttributesBIN, rows); err != nil {
			g.denied(w, r, start, principal, CapAttributesBIN, rows, err)
			return
		}
	}

	// Attributes leak less than a full PAN, but last-four plus BIN across a large
	// enough set is still worth harvesting, and the principal carries a rate for
	// a reason. Enforce it.
	if !g.enforceRate(w, r, start, principal, CapAttributes, rows) {
		return
	}

	status := g.forward(w, r, g.cfg.VaultUpstream+"/v1/attributes", g.cfg.VaultCredential, body)
	g.finish(r, start, principal, CapAttributes, status, rows, "")
}

func (g *Gateway) handleHealth(w http.ResponseWriter, r *http.Request) {
	// Says nothing about upstreams. A health endpoint is usually the least
	// authenticated thing on a service, and this one faces the outside.
	g.respond(w, http.StatusOK, map[string]any{"status": "ok"})
}

// authenticate resolves the principal and reads the body once.
func (g *Gateway) authenticate(w http.ResponseWriter, r *http.Request, start time.Time, cap Capability) (Principal, []byte, bool) {
	principal, err := g.auth.Authenticate(r)
	if err != nil {
		g.log.Warn("unauthenticated request", "path", r.URL.Path, "remote", r.RemoteAddr)
		g.finish(r, start, Principal{Name: "-"}, cap, http.StatusUnauthorized, 0, "unauthenticated")
		g.fail(w, http.StatusUnauthorized, "unauthenticated")
		return Principal{}, nil, false
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRequestBytes))
	if err != nil {
		g.finish(r, start, principal, cap, http.StatusBadRequest, 0, "body too large")
		g.fail(w, http.StatusBadRequest, "request body too large")
		return Principal{}, nil, false
	}
	return principal, body, true
}

// forward relays the body to an upstream and copies the response back.
//
// The body is passed through rather than re-encoded so that PAN-bearing content
// is not decoded and re-serialised here — fewer copies in the process that has
// no business holding them at all.
func (g *Gateway) forward(w http.ResponseWriter, r *http.Request, upstream, credential string, body []byte) int {
	req, err := http.NewRequestWithContext(r.Context(), "POST", upstream, bytes.NewReader(body))
	if err != nil {
		g.log.Error("building upstream request", "upstream", upstream, "error", err)
		g.fail(w, http.StatusInternalServerError, "internal error")
		return http.StatusInternalServerError
	}
	req.Header.Set("Content-Type", "application/json")
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	// The backend records this alongside its own view of the request, which is
	// what makes the two audit trails joinable.
	reqid.SetHeader(req, reqid.FromContext(r.Context()))

	resp, err := g.http.Do(req) // #nosec G704 -- forwards to the operator-configured VaultUpstream only
	if err != nil {
		g.log.Error("upstream call failed", "upstream", upstream, "error", err)
		g.fail(w, http.StatusBadGateway, "upstream unavailable")
		return http.StatusBadGateway
	}
	defer resp.Body.Close()

	w.Header().Set("Content-Type", "application/json")
	// Responses can carry PANs. Nothing may cache them.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	if _, err := io.Copy(w, io.LimitReader(resp.Body, MaxRequestBytes)); err != nil {
		g.log.Debug("copying upstream response", "error", err)
	}
	return resp.StatusCode
}

func (g *Gateway) denied(w http.ResponseWriter, r *http.Request, start time.Time, p Principal, cap Capability, rows int, err error) {
	g.log.Warn("request denied", "principal", p.Name, "capability", cap,
		"rows", rows, "error", err)
	g.finish(r, start, p, cap, http.StatusForbidden, rows, err.Error())

	// The row-ceiling message is actionable and discloses nothing; a missing
	// capability is answered with a bare "forbidden".
	if errors.Is(err, ErrRowLimit) {
		g.fail(w, http.StatusForbidden, err.Error())
		return
	}
	g.fail(w, http.StatusForbidden, "forbidden")
}

func (g *Gateway) finish(r *http.Request, start time.Time, p Principal, cap Capability, status, rows int, errStr string) {
	ev := AuditEvent{
		Time: start, Principal: p.Name, Capability: cap, Path: r.URL.Path,
		Rows: rows, Status: status, Duration: time.Since(start),
		Remote: r.RemoteAddr, Err: errStr,
		RequestID: reqid.FromContext(r.Context()),
	}
	g.audit.Record(r.Context(), ev)
	g.m.record(ev)
}

func (g *Gateway) fail(w http.ResponseWriter, status int, msg string) {
	g.respond(w, status, map[string]any{"error": msg})
}

func (g *Gateway) respond(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		g.log.Error("writing response", "error", err)
	}
}

// EvictIdleLimiters drops rate-limit buckets untouched for maxIdle. Call it
// periodically; it is not started automatically because the caller owns the
// process's goroutines.
func (g *Gateway) EvictIdleLimiters(maxIdle time.Duration) int {
	return g.rate.evictIdle(maxIdle)
}
