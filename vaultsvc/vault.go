// Package vaultsvc is the process that holds the DEK.
//
// It is the other half of section 4's capability split. The tokenize service
// holds k_index and all 500M mappings and cannot read this table; this service
// holds the DEK and has no index. Two independent compromises are required to
// recover PANs, and that property is now enforced by process boundary rather
// than by key policy — because Vault-as-keystore hands out raw key material,
// and whoever has the bytes can both encrypt and decrypt.
//
// # Store and fetch are separate capabilities
//
// Section 4: "the vault service owns the DEK and exposes store and fetch under
// separate authorization." The tokenize service needs store and must never have
// fetch. That is not a deployment convention here — Authorize is consulted per
// capability, and a principal without CapFetch cannot reach a decrypt path at
// all.
//
// # Fetch streams
//
// Section 7 is blunt that the bulk detokenize output is where a breach
// realistically happens: everything upstream holds zero raw PAN, and then a job
// writes a file of live card numbers. So Fetch hands each PAN to a callback in
// a buffer it then zeroes, rather than returning a map for the caller to
// accumulate. Nothing in this package ever holds the whole result set.
package vaultsvc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xogtatech/artio-custody/core/fault"
	"github.com/xogtatech/artio-custody/core/gcmsiv"
	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/pan"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/tokenizesvc/keyversions"
	"github.com/xogtatech/artio-custody/vaultsvc/vaultstore"
	"github.com/xogtatech/artio-ingest/artio-obs/metrics"
	"github.com/xogtatech/artio-ingest/artio-obs/reqid"
)

// ErrTokensNotFound reports tokens the vault has no record of.
//
// Section 7: this is a security event, not a routine miss. It means either a
// forged or guessed token — a probing signal — or a lost mapping, the orphan
// case from section 9. Returning it as an error rather than a gap in the
// results is deliberate: "in a 10M-row bulk job, a handful of silently skipped
// rows is exactly how the orphan case stays invisible for months."
type ErrTokensNotFound struct {
	// Missing lists the tokens with no row, capped for logging. Tokens carry
	// no information about a card, so they are safe to log in full.
	Missing []token.Token

	// Count is the true number missing, which may exceed len(Missing).
	Count int

	// Requested is the batch size, for the ratio that distinguishes one stale
	// token from a scan.
	Requested int
}

func (e *ErrTokensNotFound) Error() string {
	return fmt.Sprintf("vaultsvc: %d of %d tokens not found in the vault "+
		"(forged/guessed token, or a lost mapping — see design section 7)",
		e.Count, e.Requested)
}

// maxReportedMissing bounds how many missing tokens are carried in an error.
// A scan produces millions; the first few are enough to investigate with.
const maxReportedMissing = 32

// Auditor records access. Section 7 requires per-request authorization and full
// audit including row counts, because a 10M-row job should need different
// approval from a 100-row job.
type Auditor interface {
	Record(ctx context.Context, ev AuditEvent)
}

// AuditEvent is one access. It never carries a PAN.
type AuditEvent struct {
	Time       time.Time
	Principal  string
	Capability Capability
	Requested  int
	Returned   int
	Missing    int
	DEKVersion int
	Duration   time.Duration
	Err        string

	// RequestID is the gateway's identifier for the request that led here.
	// This service authenticates the gateway, not the end caller, so on its
	// own it can only record principal=gateway. The id is what lets an
	// investigator join this line to the gateway's, which does know who asked.
	RequestID string
}

// slogAuditor writes audit events to a logger.
type slogAuditor struct{ log *slog.Logger }

// NewSlogAuditor returns an Auditor backed by a structured logger.
//
// A real deployment sends these to an append-only store the service cannot
// rewrite. This exists so the audit path is exercised rather than stubbed.
func NewSlogAuditor(log *slog.Logger) Auditor { return slogAuditor{log: log} }

func (a slogAuditor) Record(ctx context.Context, ev AuditEvent) {
	if ev.RequestID == "" {
		ev.RequestID = reqid.FromContext(ctx)
	}
	level := slog.LevelInfo
	if ev.Missing > 0 || ev.Err != "" {
		level = slog.LevelWarn
	}
	a.log.LogAttrs(ctx, level, "vault access",
		slog.String("principal", ev.Principal),
		slog.String("request_id", ev.RequestID),
		slog.String("capability", string(ev.Capability)),
		slog.Int("requested", ev.Requested),
		slog.Int("returned", ev.Returned),
		slog.Int("missing", ev.Missing),
		slog.Duration("duration", ev.Duration),
		slog.String("error", ev.Err))
}

// metricsAuditor counts what the audit records, so a dashboard can show
// vault traffic by capability and outcome without parsing the audit log.
// It never sees a PAN either: it counts the same event the logger sees.
type metricsAuditor struct {
	next    Auditor
	access  *metrics.CounterVec
	rows    *metrics.CounterVec
	latency *metrics.HistogramVec
}

// NewMetricsAuditor wraps an Auditor with counters on reg.
func NewMetricsAuditor(next Auditor, reg *metrics.Registry) Auditor {
	if reg == nil {
		reg = metrics.Default
	}
	return metricsAuditor{
		next: next,
		access: reg.NewCounter("vault_access_total",
			"Vault accesses by capability and outcome (ok, partial, error).", "capability", "outcome"),
		rows: reg.NewCounter("vault_rows_total",
			"Tokens requested, returned and missing, by capability.", "capability", "kind"),
		latency: reg.NewHistogram("vault_access_seconds",
			"Vault access latency by capability.", nil, "capability"),
	}
}

func (a metricsAuditor) Record(ctx context.Context, ev AuditEvent) {
	outcome := "ok"
	switch {
	case ev.Err != "":
		outcome = "error"
	case ev.Missing > 0:
		outcome = "partial"
	}
	c := string(ev.Capability)
	a.access.With(c, outcome).Inc()
	a.rows.With(c, "requested").Add(float64(ev.Requested))
	a.rows.With(c, "returned").Add(float64(ev.Returned))
	a.rows.With(c, "missing").Add(float64(ev.Missing))
	a.latency.With(c).Observe(ev.Duration.Seconds())
	if a.next != nil {
		a.next.Record(ctx, ev)
	}
}

// Keyset holds the DEK versions this service can use.
//
// Rotation needs two live at once. Section 10: "Vault provisions DEK_v1 and
// DEK_v2; the vault service streams its own table, decrypting under v1 and
// re-encrypting under v2." Reads must therefore work under any retained
// version while writes use exactly one.
//
// Section 10.1 also warns that DEK version retention must cover the backup
// window: if the oldest retained version is dropped before the oldest backup
// ages out, that backup becomes genuinely unrecoverable rather than merely slow
// to recover.
type Keyset struct {
	mu      sync.RWMutex
	aeads   map[int]*gcmsiv.AEAD
	keys    map[int]*keys.Key
	checks  map[int][]byte // keyversions.CheckDEK of each
	current int
}

// NewKeyset builds a keyset around the version writes should use.
func NewKeyset(current *keys.Key) (*Keyset, error) {
	ks := &Keyset{
		aeads:  make(map[int]*gcmsiv.AEAD),
		keys:   make(map[int]*keys.Key),
		checks: make(map[int][]byte),
	}
	if err := ks.Add(current); err != nil {
		return nil, err
	}
	ks.current = current.Version()
	return ks, nil
}

// Add makes a DEK version available for decryption.
func (ks *Keyset) Add(k *keys.Key) error {
	// The capability split, checked rather than assumed: this process must
	// never be handed k_index.
	if k.Purpose() != keys.PurposeDEK {
		return fmt.Errorf("vaultsvc: keyset needs %q, got %q", keys.PurposeDEK, k.Purpose())
	}
	aead, err := gcmsiv.New(k.Bytes())
	if err != nil {
		return fmt.Errorf("vaultsvc: DEK v%d: %w", k.Version(), err)
	}

	ks.mu.Lock()
	defer ks.mu.Unlock()
	ks.aeads[k.Version()] = aead
	ks.keys[k.Version()] = k
	ks.checks[k.Version()] = keyversions.CheckDEK(aead)
	return nil
}

// check is what the DEK of a version makes of nothing, or nil.
func (ks *Keyset) check(version int) []byte {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.checks[version]
}

// SetCurrent selects the version new writes use. The version must already be
// present.
func (ks *Keyset) SetCurrent(version int) error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	if _, ok := ks.aeads[version]; !ok {
		return fmt.Errorf("vaultsvc: DEK v%d is not loaded", version)
	}
	ks.current = version
	return nil
}

// Current returns the version new writes use.
func (ks *Keyset) Current() int {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	return ks.current
}

// Versions lists every loaded version.
func (ks *Keyset) Versions() []int {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	out := make([]int, 0, len(ks.aeads))
	for v := range ks.aeads {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

func (ks *Keyset) aead(version int) (*gcmsiv.AEAD, error) {
	ks.mu.RLock()
	defer ks.mu.RUnlock()
	a, ok := ks.aeads[version]
	if !ok {
		return nil, fmt.Errorf("vaultsvc: DEK v%d is not loaded; "+
			"retention must cover every version still referenced by a row or a backup", version)
	}
	return a, nil
}

// Destroy zeroizes every key in the set.
func (ks *Keyset) Destroy() error {
	ks.mu.Lock()
	defer ks.mu.Unlock()
	var firstErr error
	for _, k := range ks.keys {
		if err := k.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	ks.aeads = nil
	ks.keys = nil
	return firstErr
}

// Vault is the service's domain logic.
type Vault struct {
	store *vaultstore.Store
	ks    *Keyset
	audit Auditor
	log   *slog.Logger

	saidRetired atomic.Int64 // the retired version that MaySeal has logged
}

// New builds a Vault.
func New(store *vaultstore.Store, ks *Keyset, audit Auditor, log *slog.Logger) (*Vault, error) {
	if store == nil || ks == nil {
		return nil, errors.New("vaultsvc: store and keyset are required")
	}
	if log == nil {
		log = slog.Default()
	}
	if audit == nil {
		audit = NewSlogAuditor(log)
	}
	return &Vault{store: store.Holding(ks.check), ks: ks, audit: audit, log: log}, nil
}

// StoreRequest is one PAN to seal.
type StoreRequest struct {
	Token token.Token
	PAN   []byte
}

// Store seals PANs under the current DEK and writes them.
//
// This is the narrow store(token, PAN) call from section 4 — the only way the
// tokenize service can put a PAN into the vault, and the reason it needs no DEK
// of its own.
//
// The caller's PANs are zeroed on return. Every intermediate this function
// creates is zeroed too: the packed plaintext, and the request slice's copies.
func (v *Vault) Store(ctx context.Context, principal string, reqs []StoreRequest) error {
	start := time.Now()
	version := v.ks.Current()

	defer func() {
		for i := range reqs {
			pan.Zero(reqs[i].PAN)
		}
	}()

	if len(reqs) == 0 {
		return nil
	}

	aead, err := v.ks.aead(version)
	if err != nil {
		return err
	}

	rows := make([]vaultstore.Row, len(reqs))
	var packed [pan.PackedLen]byte
	defer clear(packed[:])

	for i, r := range reqs {
		if r.Token.IsZero() {
			return fmt.Errorf("vaultsvc: request %d carries the reserved zero token", i)
		}
		if err := pan.Pack(&packed, r.PAN); err != nil {
			// The PAN is never in the error — position is what an operator
			// needs to find the row in the source anyway.
			return fmt.Errorf("vaultsvc: request %d: %w", i, err)
		}

		// nonce = token. Unique by database constraint, so it never repeats,
		// it does not need storing, and RFC 8452 folds it into tag derivation
		// — which binds each ciphertext to its own token for free.
		nonce := r.Token.Nonce()
		rows[i] = vaultstore.Row{
			Token:      r.Token,
			CT:         aead.Seal(nil, nonce[:], packed[:], nil),
			DEKVersion: version,
		}
	}

	// Between producing the ciphertext and writing it. Dying here leaves
	// nothing behind — the token has not been recorded anywhere.
	if ferr := fault.Point(fault.VaultAfterSeal); ferr != nil {
		err = ferr
	} else {
		err = v.store.Put(ctx, rows)
	}

	v.audit.Record(ctx, AuditEvent{
		Time: start, Principal: principal, Capability: CapStore,
		Requested: len(reqs), Returned: len(reqs), DEKVersion: version,
		Duration: time.Since(start), Err: errString(err),
	})
	return err
}

// FetchStats describes what a fetch did.
type FetchStats struct {
	Requested int
	Returned  int
	Missing   int
}

// Fetch decrypts and streams PANs to fn.
//
// fn receives a buffer that is reused and zeroed between rows. It must not
// retain the slice. Section 7's guidance for the output — stream to
// destination, do not stage on local disk — only works if the service does not
// accumulate the result set either.
//
// A token with no row does not silently produce nothing: the returned error is
// *ErrTokensNotFound, and the caller is expected to alert on it. Section 7 is
// explicit that a token-not-found is a security event.
func (v *Vault) Fetch(ctx context.Context, principal string, tokens []token.Token, fn func(token.Token, []byte) error) (FetchStats, error) {
	start := time.Now()
	stats := FetchStats{Requested: len(tokens)}
	if len(tokens) == 0 {
		return stats, nil
	}

	// Sorting is section 7's merge scan: the vault is token-ordered, so a
	// sorted request walks it in one pass rather than probing at random.
	sorted := slices.Clone(tokens)
	slices.SortFunc(sorted, func(a, b token.Token) int { return a.Compare(b) })

	raw := make([][]byte, len(sorted))
	for i := range sorted {
		t := sorted[i]
		raw[i] = t[:]
	}

	rows, err := v.store.Get(ctx, raw)
	if err != nil {
		v.recordFetch(ctx, principal, start, stats, err)
		return stats, err
	}

	// One reusable buffer for the plaintext, zeroed after every row.
	buf := make([]byte, 0, pan.MaxLen)
	defer func() { pan.Zero(buf[:cap(buf)]) }()

	found := make(map[token.Token]struct{}, len(rows))
	for _, row := range rows {
		aead, err := v.ks.aead(row.DEKVersion)
		if err != nil {
			v.recordFetch(ctx, principal, start, stats, err)
			return stats, err
		}

		nonce := row.Token.Nonce()
		packed, err := aead.Open(nil, nonce[:], row.CT, nil)
		if err != nil {
			// A row that will not authenticate under its own token means the
			// ciphertext was moved between rows, or the table is corrupt.
			// Section 3: shuffling rows produces decrypt failures, by design.
			err = fmt.Errorf("vaultsvc: token %v failed to authenticate; "+
				"the row may have been moved between tokens: %w", row.Token, err)
			v.recordFetch(ctx, principal, start, stats, err)
			return stats, err
		}

		var arr [pan.PackedLen]byte
		copy(arr[:], packed)
		clear(packed)

		buf = buf[:0]
		buf, err = pan.Unpack(buf, &arr)
		clear(arr[:])
		if err != nil {
			v.recordFetch(ctx, principal, start, stats, err)
			return stats, err
		}

		cbErr := fn(row.Token, buf)
		pan.Zero(buf)
		if cbErr != nil {
			v.recordFetch(ctx, principal, start, stats, cbErr)
			return stats, cbErr
		}

		found[row.Token] = struct{}{}
		stats.Returned++
	}

	// Anything not returned is missing, and missing is an event.
	var missing []token.Token
	for _, t := range sorted {
		if _, ok := found[t]; !ok {
			stats.Missing++
			if len(missing) < maxReportedMissing {
				missing = append(missing, t)
			}
		}
	}

	if stats.Missing > 0 {
		nf := &ErrTokensNotFound{Missing: missing, Count: stats.Missing, Requested: len(tokens)}
		v.recordFetch(ctx, principal, start, stats, nf)
		v.log.Error("tokens not found in vault — forged token or lost mapping",
			"principal", principal,
			"missing", stats.Missing,
			"requested", len(tokens),
			"sample", missing)
		return stats, nf
	}

	v.recordFetch(ctx, principal, start, stats, nil)
	return stats, nil
}

func (v *Vault) recordFetch(ctx context.Context, principal string, start time.Time, stats FetchStats, err error) {
	v.audit.Record(ctx, AuditEvent{
		Time: start, Principal: principal, Capability: CapFetch,
		Requested: stats.Requested, Returned: stats.Returned, Missing: stats.Missing,
		Duration: time.Since(start), Err: errString(err),
	})
}

// Attributes are the non-CHD facts about a card.
//
// This is the lever in section 13 that removes most consumers from PCI scope.
// Most requesters asking for a full PAN actually need last four for display, a
// BIN for routing, or a stable identifier to join on — and the token already is
// the third. Serving the first two here keeps those consumers out of scope
// entirely and shrinks the detokenize population to those that genuinely need a
// card number.
type Attributes struct {
	Token token.Token `json:"token"`
	Last4 string      `json:"last4"`

	// BIN is populated only when the request asks for it and the principal is
	// permitted. Last four alone is uncontroversial; BIN combined with last
	// four carries truncation and reconstitution nuance in PCI DSS v4.0, so
	// the design requires the attribute list to be signed off before it is
	// exposed. CapAttributesBIN is that sign-off, in code.
	BIN string `json:"bin,omitempty"`

	// Brand is derived from the leading digits, not from an issuer database.
	Brand string `json:"brand,omitempty"`
}

// AttributesRequest parameterises an attribute lookup.
type AttributesRequest struct {
	Tokens []token.Token

	// IncludeBIN requires CapAttributesBIN.
	IncludeBIN bool
	BINLength  int
}

// Attributes returns non-CHD attributes for tokens.
//
// It decrypts internally — there is no other way to reach last four — but no
// PAN leaves this function. Each plaintext lives for one loop iteration in a
// buffer that is then zeroed.
func (v *Vault) Attributes(ctx context.Context, principal string, req AttributesRequest) ([]Attributes, error) {
	start := time.Now()
	binLen := req.BINLength
	if binLen <= 0 {
		binLen = 6
	}

	out := make([]Attributes, 0, len(req.Tokens))
	stats, err := v.Fetch(ctx, principal, req.Tokens, func(t token.Token, p []byte) error {
		a := Attributes{Token: t, Brand: brandOf(p)}

		l4, err := pan.Last4(p)
		if err != nil {
			return err
		}
		a.Last4 = string(l4[:])

		if req.IncludeBIN {
			bin, err := pan.BIN(p, binLen)
			if err != nil {
				return err
			}
			a.BIN = string(bin)
		}
		out = append(out, a)
		return nil
	})

	// Fetch already audited itself as CapFetch; record the attribute view too,
	// because the approval that permits attributes is not the one that permits
	// full PANs.
	v.audit.Record(ctx, AuditEvent{
		Time: start, Principal: principal, Capability: CapAttributes,
		Requested: stats.Requested, Returned: stats.Returned, Missing: stats.Missing,
		Duration: time.Since(start), Err: errString(err),
	})
	if err != nil {
		return out, err
	}
	return out, nil
}

// brandOf identifies the card scheme from its leading digits.
//
// Prefix ranges only — no issuer database, no network call. Brand is not
// cardholder data and is one of the attributes that keeps a display-only
// consumer out of scope.
func brandOf(p []byte) string {
	if len(p) < 2 {
		return ""
	}
	two := (int(p[0]-'0') * 10) + int(p[1]-'0')

	switch {
	case p[0] == '4':
		return "visa"
	case two >= 51 && two <= 55:
		return "mastercard"
	case two == 34 || two == 37:
		return "amex"
	case two == 36 || two == 38 || (two >= 30 && two <= 35):
		return "diners"
	case two == 65:
		return "discover"
	case two == 35:
		return "jcb"
	default:
		if len(p) >= 4 {
			four := two*100 + int(p[2]-'0')*10 + int(p[3]-'0')
			if four >= 2221 && four <= 2720 {
				return "mastercard"
			}
			if four == 6011 {
				return "discover"
			}
		}
		return "unknown"
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
