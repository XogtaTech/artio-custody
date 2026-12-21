// Package vaultclient is the tokenize service's side of the narrow store call.
//
// Section 4: new PANs are handed to the vault service through a narrow
// store(token, PAN) call; the vault service owns the DEK and exposes store and
// fetch under separate authorization. This client can only store. There is no
// fetch method here, and the credential it carries is provisioned with CapStore
// alone — the vault service rejects a principal holding both at startup.
//
// That is the whole point. The high-volume service that holds all 500M
// mappings still cannot read the vault, enforced now by process boundary rather
// than key policy.
package vaultclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/xogtatech/artio-custody/core/netproxy"
	"github.com/xogtatech/artio-custody/core/pan"
	"github.com/xogtatech/artio-custody/core/tlsconf"
	"github.com/xogtatech/artio-custody/tokenizesvc/batch"
)

// Client stores sealed PANs in the vault service.
type Client struct {
	endpoint   string
	credential string
	http       *http.Client
	maxBatch   int
}

// Config parameterises a Client.
type Config struct {
	// Endpoint is the vault service's base URL.
	Endpoint string

	// Credential is the bearer token. Provisioned with CapStore only.
	Credential string

	// MaxBatch chunks large requests. The vault service caps a body at 8 MB;
	// at roughly 40 bytes of JSON per entry, 20k entries stays well inside it.
	MaxBatch int

	// TLS verifies the vault service and presents this service's own
	// certificate to it; across hosts this carries the sealed PAN. Nil
	// verifies an https endpoint against the system roots. A configuration
	// with InsecureSkipVerify is refused.
	TLS *tls.Config

	// AllowLoopbackHTTP accepts a plain http Endpoint to a loopback address
	// (127.0.0.0/8, ::1, localhost), for development, with a warning: the
	// -allow-loopback-http flag or ARTIO_ALLOW_LOOPBACK_HTTP=1, as
	// tlsconf.LoopbackHTTPAllowed resolves them. http to any other host, and
	// an Endpoint carrying credentials, are refused regardless.
	AllowLoopbackHTTP bool

	// Logger receives the plaintext-link warning; nil means slog.Default.
	Logger *slog.Logger

	Timeout time.Duration
}

// New builds a Client.
func New(cfg Config) (*Client, error) {
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("vaultclient: no endpoint configured")
	}
	if cfg.Credential == "" {
		return nil, fmt.Errorf("vaultclient: no credential configured")
	}
	// The own-link rule, here so every caller gets it and not only
	// cmd/tokenize.
	plaintext, err := tlsconf.CheckLink("the vault endpoint", cfg.Endpoint, cfg.AllowLoopbackHTTP)
	if err != nil {
		return nil, fmt.Errorf("vaultclient: %w", err)
	}
	if err := tlsconf.CheckClientTLS("the vault client's TLS", cfg.TLS); err != nil {
		return nil, fmt.Errorf("vaultclient: %w", err)
	}
	if plaintext {
		log := cfg.Logger
		if log == nil {
			log = slog.Default()
		}
		log.Warn(tlsconf.LinkWarning("the vault endpoint"), "endpoint", cfg.Endpoint)
	}
	if cfg.MaxBatch <= 0 {
		cfg.MaxBatch = 20000
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	tr, err := transportFor(cfg.TLS)
	if err != nil {
		return nil, err
	}
	return &Client{
		endpoint:   cfg.Endpoint,
		credential: cfg.Credential,
		maxBatch:   cfg.MaxBatch,
		http: &http.Client{
			Timeout:   cfg.Timeout,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return fmt.Errorf("vaultclient: redirects are not permitted")
			},
		},
	}, nil
}

// IdleConnsPerHost is how many connections to the vault are kept for reuse.
//
// http.DefaultTransport allows two. That is a browser's number: it assumes many
// hosts and little concurrency per host. This client is the opposite — one
// upstream, hundreds of concurrent stores — so every request beyond the second
// opened a fresh socket, used it once and left it in TIME_WAIT. On a 112-core
// node minting 100M rows that consumed the whole ephemeral range
// (32768-60999) in about sixteen minutes and the run died with 21,536 of:
//
//	dial tcp ...:8444: connect: cannot assign requested address
//
// while the vault itself was healthy and had never restarted.
// 4096, not 512: assign() fans out across every partition, so one batch can
// issue `partitions` concurrent stores and many batches run at once. At 64
// partitions and 128 client concurrency the peak is thousands. 512 cut the
// failures from 21,536 to 4,908 but did not remove them.
const IdleConnsPerHost = 4096

// transportFor starts from the default transport's timeouts with the estate's
// proxy rule (netproxy: HTTPS_PROXY/NO_PROXY honoured, host-local addresses
// always direct, a malformed proxy refused), and raises the per-host idle
// pool to match how this client is actually used. TLS is added when the
// estate has any.
func transportFor(cfg *tls.Config) (*http.Transport, error) {
	tr, err := netproxy.Transport()
	if err != nil {
		return nil, fmt.Errorf("vaultclient: %w", err)
	}
	tr.MaxIdleConnsPerHost = IdleConnsPerHost
	tr.MaxIdleConns = IdleConnsPerHost * 2
	if cfg != nil {
		tr.TLSClientConfig = cfg
	}
	return tr, nil
}

var _ batch.VaultWriter = (*Client)(nil)

type storeEntry struct {
	Token string `json:"token"`
	PAN   string `json:"pan"`
}

type storeBody struct {
	Entries []storeEntry `json:"entries"`
}

// Store sends PANs to the vault service.
//
// Every entry must be durable before the caller records its token in
// pan_index. The batch pipeline relies on that ordering: a pan_index row
// without its vault counterpart is an orphan — a token in a caller's hands that
// can never be detokenized, and section 9 is explicit that this is not
// recoverable by backfill.
//
// The entries' PAN buffers are zeroed before returning, on every path. The
// JSON encoder still copies them onto the heap, which is the same residual as
// the Vault key fetch in docs/deviations.md and is not fixable while JSON is
// the transport.
func (c *Client) Store(ctx context.Context, entries []batch.VaultEntry) error {
	defer func() {
		for i := range entries {
			pan.Zero(entries[i].PAN)
		}
	}()

	for off := 0; off < len(entries); off += c.maxBatch {
		end := min(off+c.maxBatch, len(entries))
		if err := c.storeChunk(ctx, entries[off:end]); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) storeChunk(ctx context.Context, entries []batch.VaultEntry) error {
	body := storeBody{Entries: make([]storeEntry, len(entries))}
	for i, e := range entries {
		body.Entries[i] = storeEntry{Token: e.Token.String(), PAN: string(e.PAN)}
	}

	raw, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("vaultclient: encoding request: %w", err)
	}
	// The encoded body is plaintext PANs. Zero it once the request is done
	// rather than leaving it for the collector.
	defer clear(raw)

	req, err := http.NewRequestWithContext(ctx, "POST", c.endpoint+"/v1/store", bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("vaultclient: building request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.credential)

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("vaultclient: storing %d PANs: %w", len(entries), err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// The response may quote request content, so it is summarised rather
		// than forwarded. The count and status are what a caller can act on.
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("vaultclient: vault service returned %d storing %d PANs",
			resp.StatusCode, len(entries))
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	return nil
}

// Live reports whether the vault service answers its liveness probe, using
// this client's TLS configuration.
//
// The readiness probe used to build its own request with http.DefaultClient,
// which carries no estate CA and no client certificate: it reported the vault
// as "certificate signed by unknown authority" while the same endpoint,
// queried with the configured material, answered 200. The service was healthy
// and declared itself not ready, and the gateway in front of it refused to
// come up.
func (c *Client) Live(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+"/live", nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vault answered %d", resp.StatusCode)
	}
	return nil
}
