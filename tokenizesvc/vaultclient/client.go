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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/xogtatech/snook-custody/core/pan"
	"github.com/xogtatech/snook-custody/tokenizesvc/batch"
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
	if cfg.MaxBatch <= 0 {
		cfg.MaxBatch = 20000
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	return &Client{
		endpoint:   cfg.Endpoint,
		credential: cfg.Credential,
		maxBatch:   cfg.MaxBatch,
		http: &http.Client{
			Timeout: cfg.Timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return fmt.Errorf("vaultclient: redirects are not permitted")
			},
		},
	}, nil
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
