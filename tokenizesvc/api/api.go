package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/obs"
	"github.com/xogtatech/artio-custody/core/obs/health"
	"github.com/xogtatech/artio-custody/core/obs/metrics"
	"github.com/xogtatech/artio-custody/core/pan"
	"github.com/xogtatech/artio-custody/core/shard"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/tokenizesvc/batch"
	"github.com/xogtatech/artio-custody/tokenizesvc/pgstore"
)

// MaxRequestBytes bounds an interactive request body.
const MaxRequestBytes = 4 << 20

// MaxBatchRequestBytes bounds a bulk batch body. The file parser is a separate,
// keyless process that speaks this endpoint; a batch of tens of thousands of
// PANs is ~20 bytes each, so this is generous.
const MaxBatchRequestBytes = 64 << 20

// Config parameterises the API.
type Config struct {
	// MicroBatchWindow is how long a new PAN waits to be batched with others.
	// Section 6 gives 10 to 20 ms; the trade is latency against commits per
	// second, and both ends of that range are affordable.
	MicroBatchWindow time.Duration

	// MaxMicroBatch fires a batch early once this many are queued.
	MaxMicroBatch int

	Logger *slog.Logger

	// Metrics receives the service's counters; nil means metrics.Default.
	Metrics *metrics.Registry

	// Observe carries the tracer and HTTP metrics the routes record
	// against. A request id is always attached whatever this says: the
	// gateway stamps one and the audit needs it.
	Observe obs.Options
}

// HMACClient computes pan_hmac. Satisfied by hmacwire.Client.
type HMACClient interface {
	SumBatch(dst []index.Key, pans [][]byte) error
}

// Server is the tokenize service's HTTP API.
//
// It holds no key material of its own: hashing goes to the HMAC service over a
// unix socket, and sealing goes to the vault service over the network. This
// process holds the lookup structure and talks to Postgres.
type Server struct {
	hmac      HMACClient
	shards    *shard.Store
	store     *pgstore.Store
	tokenizer *batch.Tokenizer
	batcher   *microBatcher
	log       *slog.Logger
	obs       obs.Options
	pans      *metrics.CounterVec
}

// NewServer builds the API.
func NewServer(cfg Config, hmac HMACClient, tokenizer *batch.Tokenizer, shards *shard.Store, store *pgstore.Store) (*Server, error) {
	if hmac == nil || tokenizer == nil || shards == nil || store == nil {
		return nil, errors.New("api: hmac client, tokenizer, shards and store are all required")
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Metrics == nil {
		cfg.Metrics = metrics.Default
	}
	cfg.Observe.RequestID = true
	batcher := newMicroBatcher(tokenizer, cfg.MicroBatchWindow, cfg.MaxMicroBatch)
	batcher.gauge = cfg.Metrics.NewGauge("tokenize_microbatch_pending",
		"PANs waiting in the micro-batcher for the window to close.").With()
	return &Server{
		hmac:      hmac,
		shards:    shards,
		store:     store,
		tokenizer: tokenizer,
		batcher:   batcher,
		log:       cfg.Logger,
		obs:       cfg.Observe,
		pans: cfg.Metrics.NewCounter("tokenize_pans_total",
			"PANs accepted by the tokenize service, by route.", "route"),
	}, nil
}

// Routes returns the mux.
func (s *Server) Routes() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/lookup", s.handleLookup)
	mux.HandleFunc("POST /v1/tokenize", s.handleTokenize)
	// The bulk path for the separated file parser. It runs the whole batch
	// through the engine at once rather than the micro-batcher, and it is not
	// padded — the parser is a trusted in-CDE client, not an external caller, so
	// the timing-oracle mitigation that /v1/tokenize needs does not apply. It is
	// never exposed at the gateway.
	mux.HandleFunc("POST /v1/batch/tokenize", s.handleBatchTokenize)
	mux.HandleFunc("GET /health", s.handleHealth)
	// Liveness on the API listener, for the gateway's readiness probe.
	mux.Handle("GET /live", health.Live())

	// The gateway stamps a request id on every call it forwards. This
	// service dropped it until now, which left the gateway's audit line
	// with nothing on this side to join to.
	wrapped := http.NewServeMux()
	wrapped.Handle("/", obs.Middleware(mux, s.obs))
	return wrapped
}

// Close drains the micro-batcher.
func (s *Server) Close() { s.batcher.close() }

type panRequest struct {
	PANs []string `json:"pans"`
}

type lookupResponse struct {
	Tokens []*string `json:"tokens"`
	Known  int       `json:"known"`
}

// handleLookup resolves PANs that are already known, and never creates.
//
// Section 6 gives this endpoint "tight authz" and full speed. It is safe to run
// fast precisely because it cannot mint: a caller learns only whether a card it
// already holds is known to us, which is the same thing a timing measurement
// would have told them. The oracle that matters is on the creating endpoint,
// and that one is padded.
//
// A miss is a null in the response, not an error. Unlike a token-not-found at
// the vault — which means a forged token or a lost mapping — a PAN the platform
// has never seen is the ordinary case.
func (s *Server) handleLookup(w http.ResponseWriter, r *http.Request) {
	var req panRequest
	if !s.decode(w, r, &req) {
		return
	}

	pans, ok := s.parsePANs(w, req.PANs)
	if !ok {
		return
	}
	defer zeroAll(pans)
	s.pans.With("lookup").Add(float64(len(pans)))

	keys := make([]index.Key, len(pans))
	if err := s.hmac.SumBatch(keys, pans); err != nil {
		s.log.Error("hashing lookup batch", "error", err, "count", len(pans))
		s.fail(w, http.StatusBadGateway, "hmac service unavailable")
		return
	}

	resp := lookupResponse{Tokens: make([]*string, len(keys))}
	for i, k := range keys {
		if tok, found := s.shards.Lookup(k); found {
			str := tok.String()
			resp.Tokens[i] = &str
			resp.Known++
		}
	}

	s.respond(w, http.StatusOK, resp)
}

type tokenizeResponse struct {
	Tokens []string `json:"tokens"`
}

// handleTokenize resolves PANs and assigns tokens to any that are new.
//
// Every new PAN here goes through the micro-batch window and a synchronous
// commit, so nothing is returned before its mapping is durable on both sides —
// section 9's ordering rule applies to this path exactly as it does to the file
// path.
//
// The response is deliberately uniform: the caller cannot tell from the body
// which PANs were already known and which were just created. The gateway's
// fixed-floor padding closes the same gap in the timing.
func (s *Server) handleTokenize(w http.ResponseWriter, r *http.Request) {
	var req panRequest
	if !s.decode(w, r, &req) {
		return
	}

	pans, ok := s.parsePANs(w, req.PANs)
	if !ok {
		return
	}
	defer zeroAll(pans)
	s.pans.With("tokenize").Add(float64(len(pans)))

	tokens := make([]string, len(pans))
	for i, p := range pans {
		tok, err := s.batcher.submit(r.Context(), p)
		if err != nil {
			if errors.Is(err, pgstore.ErrReplicationNotEnforced) {
				// Section 9: if the standby drops, stop assigning. Degrading
				// to lookup-only is the documented alternative, and the status
				// tells the caller which it is.
				s.log.Error("assignment refused, replication not enforced", "error", err)
				s.fail(w, http.StatusServiceUnavailable,
					"token assignment is suspended: no confirmed standby")
				return
			}
			s.log.Error("tokenize failed", "error", err)
			s.fail(w, http.StatusInternalServerError, "internal error")
			return
		}
		tokens[i] = tok.String()
	}

	s.respond(w, http.StatusOK, tokenizeResponse{Tokens: tokens})
}

type batchTokenizeRequest struct {
	PANs    []string `json:"pans"`
	BatchID int64    `json:"batch_id"`
}

// handleBatchTokenize is the bulk endpoint the separated file parser calls. It
// runs one whole batch through the engine — dedupe, merge-scan, replication-
// gated assign — and returns the tokens in request order.
//
// This is the point of the split: the parser holds no key, no shards and no
// database. It parses the hostile file and speaks only this KV request; the
// engine that holds the lookup structure never touches a parquet.
func (s *Server) handleBatchTokenize(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxBatchRequestBytes)
	var req batchTokenizeRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		s.log.Warn("malformed batch body", "path", r.URL.Path)
		s.fail(w, http.StatusBadRequest, "malformed request body")
		return
	}

	pans, ok := s.parsePANs(w, req.PANs)
	if !ok {
		return
	}
	defer zeroAll(pans)
	s.pans.With("batch").Add(float64(len(pans)))

	res, err := s.tokenizer.Tokenize(r.Context(), req.BatchID, pans)
	if err != nil {
		if errors.Is(err, pgstore.ErrReplicationNotEnforced) {
			s.log.Error("batch assignment refused, replication not enforced", "error", err)
			s.fail(w, http.StatusServiceUnavailable,
				"token assignment is suspended: no confirmed standby")
			return
		}
		s.log.Error("batch tokenize failed", "error", err, "rows", len(pans))
		s.fail(w, http.StatusInternalServerError, "internal error")
		return
	}

	tokens := make([]string, len(res.Tokens))
	for i, t := range res.Tokens {
		tokens[i] = t.String()
	}
	s.respond(w, http.StatusOK, tokenizeResponse{Tokens: tokens})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	s.respond(w, http.StatusOK, map[string]any{"status": "ok"})
}

// parsePANs decodes and validates, without putting a PAN in any error.
func (s *Server) parsePANs(w http.ResponseWriter, raw []string) ([][]byte, bool) {
	if len(raw) == 0 {
		s.fail(w, http.StatusBadRequest, "no PANs supplied")
		return nil, false
	}
	out := make([][]byte, len(raw))
	for i, p := range raw {
		out[i] = []byte(p)
		if err := pan.ValidateFormat(out[i]); err != nil {
			zeroAll(out)
			// Position, not content.
			s.fail(w, http.StatusBadRequest, "malformed PAN at index "+itoa(i))
			return nil, false
		}
	}
	return out, true
}

func (s *Server) decode(w http.ResponseWriter, r *http.Request, into any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, MaxRequestBytes)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		// The body holds PANs, so the decoder's error — which can quote the
		// input — must not reach the response or the log.
		s.log.Warn("malformed request body", "path", r.URL.Path)
		s.fail(w, http.StatusBadRequest, "malformed request body")
		return false
	}
	return true
}

func (s *Server) fail(w http.ResponseWriter, status int, msg string) {
	s.respond(w, status, map[string]any{"error": msg})
}

func (s *Server) respond(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(body); err != nil {
		s.log.Error("writing response", "error", err)
	}
}

func zeroAll(pans [][]byte) {
	for _, p := range pans {
		pan.Zero(p)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var buf [20]byte
	pos := len(buf)
	for i > 0 {
		pos--
		buf[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(buf[pos:])
}

var _ = token.Zero
