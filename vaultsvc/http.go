package vaultsvc

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"pci.internal/tokenization/core/pan"
	"pci.internal/tokenization/core/reqid"
	"pci.internal/tokenization/core/token"
)

// HTTP transport for the vault service.
//
// Unlike hmacsvc, which is a unix socket and nothing else, this service has to
// be reachable from two places: the gateway, for detokenize and attribute
// requests, and the tokenize service, for the narrow store call. Section 13's
// diagram shows exactly those two edges.
//
// The gateway owns TLS, rate limiting and timing padding — it is the single
// network entry point that makes segmentation provable. This service still
// authorizes every request itself, because "the gateway checked" is not a
// control this process can verify.

// MaxRequestBytes bounds a request body. A detokenize request is a list of
// 16-hex-character tokens; 8 MB is roughly 250k of them, comfortably above any
// legitimate batch and far below anything that threatens the process.
const MaxRequestBytes = 8 << 20

// Handler serves the vault API.
type Handler struct {
	vault *Vault
	auth  Authorizer
	log   *slog.Logger
}

// NewHandler builds the HTTP handler.
func NewHandler(v *Vault, auth Authorizer, log *slog.Logger) (*Handler, error) {
	if v == nil || auth == nil {
		return nil, errors.New("vaultsvc: handler needs a vault and an authorizer")
	}
	if log == nil {
		log = slog.Default()
	}
	return &Handler{vault: v, auth: auth, log: log}, nil
}

// Routes returns the mux.
func (h *Handler) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/store", h.handleStore)
	mux.HandleFunc("POST /v1/fetch", h.handleFetch)
	mux.HandleFunc("POST /v1/attributes", h.handleAttributes)
	mux.HandleFunc("GET /health", h.handleHealth)

	// The gateway stamps every call it forwards; this picks the id up so the
	// two audit trails join.
	wrapped := http.NewServeMux()
	wrapped.Handle("/", reqid.Middleware(mux))
	return wrapped
}

type storeRequestJSON struct {
	Entries []struct {
		Token string `json:"token"`
		PAN   string `json:"pan"`
	} `json:"entries"`
}

func (h *Handler) handleStore(w http.ResponseWriter, r *http.Request) {
	principal, ok := h.authenticate(w, r)
	if !ok {
		return
	}

	var req storeRequestJSON
	if !h.decode(w, r, &req) {
		return
	}
	if err := principal.Authorize(CapStore, len(req.Entries)); err != nil {
		h.fail(w, r, principal, err)
		return
	}

	reqs := make([]StoreRequest, len(req.Entries))
	// The JSON decoder has already put these PANs on the heap and there is
	// nothing this handler can do about that — it is the same residual as the
	// Vault client in docs/deviations.md. What it can do is not add more
	// copies, and zero the ones it made.
	defer func() {
		for i := range reqs {
			pan.Zero(reqs[i].PAN)
		}
	}()

	for i, e := range req.Entries {
		tok, err := token.Parse(e.Token)
		if err != nil {
			h.fail(w, r, principal, fmt.Errorf("entry %d: %w", i, err))
			return
		}
		reqs[i] = StoreRequest{Token: tok, PAN: []byte(e.PAN)}
	}

	if err := h.vault.Store(r.Context(), principal.Name, reqs); err != nil {
		h.fail(w, r, principal, err)
		return
	}
	h.respond(w, http.StatusOK, map[string]any{"stored": len(reqs)})
}

type fetchRequestJSON struct {
	Tokens []string `json:"tokens"`
}

type fetchResponseJSON struct {
	Entries []fetchEntryJSON `json:"entries"`
	Missing []string         `json:"missing,omitempty"`
}

type fetchEntryJSON struct {
	Token string `json:"token"`
	PAN   string `json:"pan"`
}

// handleFetch returns plaintext PANs.
//
// Section 7 is direct about what this response is: "Everything upstream holds
// zero raw PAN. Then a bulk detokenize writes a file of live card numbers. None
// of the cryptography above protects that artifact."
//
// This handler is therefore the smallest one that can work, and it deliberately
// does NOT implement bulk export. A 10M-row job wants envelope encryption to
// the recipient's key, streaming to destination rather than staging, a hard TTL
// with verified deletion, and dual approval — none of which belongs in a JSON
// response body. The row ceiling on the principal is what keeps this endpoint
// to the point-lookup case it is suited for.
func (h *Handler) handleFetch(w http.ResponseWriter, r *http.Request) {
	principal, ok := h.authenticate(w, r)
	if !ok {
		return
	}

	var req fetchRequestJSON
	if !h.decode(w, r, &req) {
		return
	}
	if err := principal.Authorize(CapFetch, len(req.Tokens)); err != nil {
		h.fail(w, r, principal, err)
		return
	}

	tokens, err := parseTokens(req.Tokens)
	if err != nil {
		h.fail(w, r, principal, err)
		return
	}

	resp := fetchResponseJSON{Entries: make([]fetchEntryJSON, 0, len(tokens))}
	_, ferr := h.vault.Fetch(r.Context(), principal.Name, tokens,
		func(t token.Token, p []byte) error {
			resp.Entries = append(resp.Entries, fetchEntryJSON{
				Token: t.String(),
				PAN:   string(p), // copies; unavoidable once JSON is the transport
			})
			return nil
		})

	// A token that is not found is a security event, not a 200 with a gap.
	var notFound *ErrTokensNotFound
	if errors.As(ferr, &notFound) {
		for _, t := range notFound.Missing {
			resp.Missing = append(resp.Missing, t.String())
		}
		// 422 rather than 404: some tokens did resolve, and the caller must
		// not treat the partial result as complete.
		h.respond(w, http.StatusUnprocessableEntity, resp)
		return
	}
	if ferr != nil {
		h.fail(w, r, principal, ferr)
		return
	}
	h.respond(w, http.StatusOK, resp)
}

type attributesRequestJSON struct {
	Tokens     []string `json:"tokens"`
	IncludeBIN bool     `json:"include_bin"`
	BINLength  int      `json:"bin_length"`
}

// handleAttributes serves the non-CHD attributes.
//
// This is the endpoint that removes consumers from PCI scope. Section 13: most
// requesters asking for a full PAN need last four for display, a BIN for
// routing, or a stable identifier to join on — and the token already is the
// third. Serving the first two here keeps those callers out of scope entirely.
func (h *Handler) handleAttributes(w http.ResponseWriter, r *http.Request) {
	principal, ok := h.authenticate(w, r)
	if !ok {
		return
	}

	var req attributesRequestJSON
	if !h.decode(w, r, &req) {
		return
	}
	if err := principal.Authorize(CapAttributes, len(req.Tokens)); err != nil {
		h.fail(w, r, principal, err)
		return
	}
	// BIN is a separate grant: last four alone is uncontroversial, BIN plus
	// last four is not.
	if req.IncludeBIN {
		if err := principal.Authorize(CapAttributesBIN, len(req.Tokens)); err != nil {
			h.fail(w, r, principal, err)
			return
		}
	}

	tokens, err := parseTokens(req.Tokens)
	if err != nil {
		h.fail(w, r, principal, err)
		return
	}

	attrs, aerr := h.vault.Attributes(r.Context(), principal.Name, AttributesRequest{
		Tokens:     tokens,
		IncludeBIN: req.IncludeBIN,
		BINLength:  req.BINLength,
	})

	var notFound *ErrTokensNotFound
	if errors.As(aerr, &notFound) {
		missing := make([]string, 0, len(notFound.Missing))
		for _, t := range notFound.Missing {
			missing = append(missing, t.String())
		}
		h.respond(w, http.StatusUnprocessableEntity, map[string]any{
			"attributes": attrs, "missing": missing,
		})
		return
	}
	if aerr != nil {
		h.fail(w, r, principal, aerr)
		return
	}
	h.respond(w, http.StatusOK, map[string]any{"attributes": attrs})
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	// Deliberately says nothing about keys or row counts. A health endpoint is
	// usually the least authenticated thing on a service, so it should not be
	// the place that discloses which DEK versions are loaded.
	h.respond(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request) (Principal, bool) {
	principal, err := h.auth.Authenticate(r)
	if err != nil {
		h.log.Warn("unauthenticated request",
			"path", r.URL.Path, "remote", r.RemoteAddr)
		h.respond(w, http.StatusUnauthorized, map[string]any{"error": "unauthenticated"})
		return Principal{}, false
	}
	return principal, true
}

func (h *Handler) decode(w http.ResponseWriter, r *http.Request, into any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		// The body may contain PANs, so the decoder's error — which can quote
		// the offending input — must not reach the response or the log.
		h.log.Warn("malformed request body", "path", r.URL.Path)
		h.respond(w, http.StatusBadRequest, map[string]any{"error": "malformed request body"})
		return false
	}
	return true
}

// fail maps an error to a status without disclosing which check failed.
func (h *Handler) fail(w http.ResponseWriter, r *http.Request, p Principal, err error) {
	switch {
	case errors.Is(err, ErrForbidden):
		h.log.Warn("forbidden", "principal", p.Name, "path", r.URL.Path, "error", err)
		h.respond(w, http.StatusForbidden, map[string]any{"error": "forbidden"})
	case errors.Is(err, ErrRowLimit):
		h.log.Warn("row ceiling exceeded", "principal", p.Name, "error", err)
		h.respond(w, http.StatusForbidden, map[string]any{"error": err.Error()})
	case errors.Is(err, token.ErrInvalid):
		// A malformed token is the caller's mistake, not ours. Returning 500
		// here mislabels garbage input as a server fault, which pollutes
		// error-rate monitoring and lets a prober manufacture 500s at will.
		// The message is a constant — the parse error can quote the input.
		h.log.Warn("malformed token", "principal", p.Name, "path", r.URL.Path)
		h.respond(w, http.StatusBadRequest, map[string]any{"error": "malformed token"})
	default:
		// Internal errors can quote a PAN — pan.Pack's errors do not, but a
		// database driver's might. Log the detail, return a constant.
		h.log.Error("vault request failed",
			"principal", p.Name, "path", r.URL.Path, "error", err)
		h.respond(w, http.StatusInternalServerError, map[string]any{"error": "internal error"})
	}
}

func (h *Handler) respond(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	// Responses can carry PANs. Nothing may cache them.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		h.log.Error("writing response", "error", err)
	}
}

func parseTokens(raw []string) ([]token.Token, error) {
	out := make([]token.Token, len(raw))
	for i, s := range raw {
		t, err := token.Parse(s)
		if err != nil {
			return nil, fmt.Errorf("token %d: %w", i, err)
		}
		out[i] = t
	}
	return out, nil
}

// Server wraps the handler with timeouts.
func Server(addr string, h *Handler) *http.Server {
	return &http.Server{
		Addr:    addr,
		Handler: h.Routes(),
		// Bounded so a slow or stalled client cannot hold a connection to the
		// DEK-holding process open indefinitely.
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}
