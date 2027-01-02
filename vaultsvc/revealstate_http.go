package vaultsvc

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/xogtatech/artio-custody/vaultsvc/revealstate"
)

// Reveal grant counters for the gateway: POST /v1/reveal/state/charge,
// POST /v1/reveal/state/refund and POST /v1/reveal/state/used.
//
// The gateway applies the reveal policy, and the policy's ceilings, rate and
// bulk_above are counters. Kept in the gateway's memory they reset on a
// restart and multiply with every replica; the gateway holds no database
// connection by design (it sits on the edge network, which cannot reach
// Postgres), so it keeps them here, in this service's database, through
// these routes. Every replica of the gateway charges the same rows, and
// each increment checks its ceiling in the statement that makes it.
//
// The routes carry no value: a grant id, counts, durations and a hashed run
// key. They are authorised by CapRevealState and nothing else. A request's
// "now" is the gateway's clock and is not trusted: the store keeps every
// window on its database's clock, so a gateway whose clock is skewed can
// neither prune a grant's window nor charge outside it. A window_us above
// revealstate.MaxWindow is refused (400, revealstate.ErrWindowTooLong)
// before it is converted, so a value that would wrap is never used.

// RevealState is the counter store the routes use.
type RevealState interface {
	Charge(ctx context.Context, c revealstate.Charge) (revealstate.Outcome, error)
	Refund(ctx context.Context, r revealstate.Refund) error
	Used(ctx context.Context, grant string, window time.Duration, now time.Time) (int64, error)
}

// SetRevealState serves the reveal state routes from s. Without it they
// answer 503, and a gateway with a reveal policy refuses every reveal.
func (h *Handler) SetRevealState(s RevealState) { h.reveal = s }

type revealChargeJSON struct {
	Grant          string    `json:"grant"`
	Rows           int64     `json:"rows"`
	Max            int64     `json:"max"`
	WindowUS       int64     `json:"window_us"`
	Export         bool      `json:"export"`
	ClearMax       int64     `json:"clear_max"`
	ExportApproved bool      `json:"export_approved"`
	ExportMax      int64     `json:"export_max"`
	MaxFailed      int64     `json:"max_failed"`
	Rate           float64   `json:"rate"`
	Burst          float64   `json:"burst"`
	Run            string    `json:"run"`
	RunExpires     time.Time `json:"run_expires"`
	BulkAbove      int64     `json:"bulk_above"`
	Now            time.Time `json:"now"`
	Repeat         string    `json:"repeat"`
}

type revealRefundJSON struct {
	Grant    string    `json:"grant"`
	WindowUS int64     `json:"window_us"`
	Slot     int64     `json:"slot"`
	SlotLen  int64     `json:"slot_len"`
	Rows     int64     `json:"rows"`
	Export   bool      `json:"export"`
	Run      string    `json:"run"`
	Failed   int64     `json:"failed"`
	Now      time.Time `json:"now"`
	Repeat   string    `json:"repeat"`
}

type revealUsedJSON struct {
	Grant    string    `json:"grant"`
	WindowUS int64     `json:"window_us"`
	Now      time.Time `json:"now"`
}

func (h *Handler) revealStatePrincipal(w http.ResponseWriter, r *http.Request) bool {
	principal, ok := h.authenticate(w, r)
	if !ok {
		return false
	}
	if err := principal.Authorize(CapRevealState, 0); err != nil {
		h.fail(w, r, principal, err)
		return false
	}
	if h.reveal == nil {
		h.respond(w, http.StatusServiceUnavailable, map[string]any{"error": "reveal state is not configured"})
		return false
	}
	return true
}

// window is a request's window_us as a duration, or an answer of 400 when
// it is not a positive duration of at most revealstate.MaxWindow. It is
// checked before it is converted: a larger value would wrap.
func (h *Handler) window(w http.ResponseWriter, us int64) (time.Duration, bool) {
	if us > revealstate.MaxWindow.Microseconds() {
		h.respond(w, http.StatusBadRequest, map[string]any{"error": revealstate.ErrWindowTooLong.Error()})
		return 0, false
	}
	if us <= 0 {
		h.respond(w, http.StatusBadRequest, map[string]any{"error": "window_us is not a positive duration"})
		return 0, false
	}
	return time.Duration(us) * time.Microsecond, true
}

// invalid answers 400 for a charge or refund the store would refuse.
func (h *Handler) invalid(w http.ResponseWriter, err error, what string) {
	msg := what
	if errors.Is(err, revealstate.ErrWindowTooLong) {
		msg = err.Error()
	}
	h.respond(w, http.StatusBadRequest, map[string]any{"error": msg})
}

func validGrantID(s string) bool { return s != "" && len(s) <= 256 }

func validRunKey(s string) bool {
	if s == "" {
		return true
	}
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32
}

func (h *Handler) handleRevealCharge(w http.ResponseWriter, r *http.Request) {
	if !h.revealStatePrincipal(w, r) {
		return
	}
	var req revealChargeJSON
	if !h.decode(w, r, &req) {
		return
	}
	win, ok := h.window(w, req.WindowUS)
	if !ok {
		return
	}
	c := revealstate.Charge{
		Grant: req.Grant, Rows: req.Rows, Max: req.Max, Window: win,
		Export: req.Export, ClearMax: req.ClearMax, ExportApproved: req.ExportApproved, ExportMax: req.ExportMax,
		MaxFailed: req.MaxFailed, Rate: req.Rate, Burst: req.Burst, Run: req.Run, RunExpires: req.RunExpires,
		BulkAbove: req.BulkAbove, Now: req.Now, Repeat: req.Repeat,
	}
	// A ceiling of zero is never "no ceiling": the store refuses one too.
	if !validGrantID(req.Grant) || req.Rate < 0 || req.Burst < 0 || req.BulkAbove < 0 || !validRunKey(req.Run) {
		h.respond(w, http.StatusBadRequest, map[string]any{"error": "malformed charge"})
		return
	}
	if err := revealstate.ValidCharge(c); err != nil {
		h.invalid(w, err, "malformed charge")
		return
	}
	out, err := h.reveal.Charge(r.Context(), c)
	if err != nil {
		h.log.Error("reveal state charge failed", "error", err)
		h.respond(w, http.StatusServiceUnavailable, map[string]any{"error": "reveal state unavailable"})
		return
	}
	answer := map[string]any{
		"refused": out.Refused, "retry_after_us": out.RetryAfter.Microseconds(), "slot": out.Slot,
		"slot_len": out.SlotLen,
	}
	if req.Repeat != "" { // a gateway of v1.7.2 or before names none, and refuses a field that it does not know
		answer["repeat"] = out.Repeat
	}
	h.respond(w, http.StatusOK, answer)
}

func (h *Handler) handleRevealRefund(w http.ResponseWriter, r *http.Request) {
	if !h.revealStatePrincipal(w, r) {
		return
	}
	var req revealRefundJSON
	if !h.decode(w, r, &req) {
		return
	}
	win, ok := h.window(w, req.WindowUS)
	if !ok {
		return
	}
	rf := revealstate.Refund{
		Grant: req.Grant, Window: win, Slot: req.Slot, SlotLen: req.SlotLen,
		Rows: req.Rows, Export: req.Export, Run: req.Run, Failed: req.Failed, Now: req.Now, Repeat: req.Repeat,
	}
	if !validGrantID(req.Grant) || !validRunKey(req.Run) {
		h.respond(w, http.StatusBadRequest, map[string]any{"error": "malformed refund"})
		return
	}
	if err := revealstate.ValidRefund(rf); err != nil {
		h.invalid(w, err, "malformed refund")
		return
	}
	err := h.reveal.Refund(r.Context(), rf)
	if err != nil {
		h.log.Error("reveal state refund failed", "error", err)
		h.respond(w, http.StatusServiceUnavailable, map[string]any{"error": "reveal state unavailable"})
		return
	}
	h.respond(w, http.StatusOK, map[string]any{"refunded": true})
}

func (h *Handler) handleRevealUsed(w http.ResponseWriter, r *http.Request) {
	if !h.revealStatePrincipal(w, r) {
		return
	}
	var req revealUsedJSON
	if !h.decode(w, r, &req) {
		return
	}
	win, ok := h.window(w, req.WindowUS)
	if !ok {
		return
	}
	if !validGrantID(req.Grant) || req.Now.IsZero() {
		h.respond(w, http.StatusBadRequest, map[string]any{"error": "malformed request"})
		return
	}
	n, err := h.reveal.Used(r.Context(), req.Grant, win, req.Now)
	if err != nil {
		h.log.Error("reveal state read failed", "error", err)
		h.respond(w, http.StatusServiceUnavailable, map[string]any{"error": "reveal state unavailable"})
		return
	}
	h.respond(w, http.StatusOK, map[string]any{"used": n})
}
