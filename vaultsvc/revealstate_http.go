package vaultsvc

import (
	"context"
	"encoding/hex"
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
// neither prune a grant's window nor charge outside it.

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
}

type revealRefundJSON struct {
	Grant    string    `json:"grant"`
	WindowUS int64     `json:"window_us"`
	Slot     int64     `json:"slot"`
	Rows     int64     `json:"rows"`
	Export   bool      `json:"export"`
	Run      string    `json:"run"`
	Failed   int64     `json:"failed"`
	Now      time.Time `json:"now"`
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
	// A ceiling of zero is never "no ceiling": the store refuses one too.
	if !validGrantID(req.Grant) || req.Rows < 0 || req.Max <= 0 || req.WindowUS <= 0 || req.MaxFailed <= 0 ||
		(!req.Export && req.ClearMax <= 0) || (req.Export && !req.ExportApproved && req.ExportMax <= 0) ||
		req.Rate < 0 || req.Burst < 0 || req.BulkAbove < 0 || !validRunKey(req.Run) || req.Now.IsZero() {
		h.respond(w, http.StatusBadRequest, map[string]any{"error": "malformed charge"})
		return
	}
	out, err := h.reveal.Charge(r.Context(), revealstate.Charge{
		Grant: req.Grant, Rows: req.Rows, Max: req.Max, Window: time.Duration(req.WindowUS) * time.Microsecond,
		Export: req.Export, ClearMax: req.ClearMax, ExportApproved: req.ExportApproved, ExportMax: req.ExportMax,
		MaxFailed: req.MaxFailed, Rate: req.Rate, Burst: req.Burst, Run: req.Run, RunExpires: req.RunExpires,
		BulkAbove: req.BulkAbove, Now: req.Now,
	})
	if err != nil {
		h.log.Error("reveal state charge failed", "error", err)
		h.respond(w, http.StatusServiceUnavailable, map[string]any{"error": "reveal state unavailable"})
		return
	}
	h.respond(w, http.StatusOK, map[string]any{
		"refused": out.Refused, "retry_after_us": out.RetryAfter.Microseconds(), "slot": out.Slot,
	})
}

func (h *Handler) handleRevealRefund(w http.ResponseWriter, r *http.Request) {
	if !h.revealStatePrincipal(w, r) {
		return
	}
	var req revealRefundJSON
	if !h.decode(w, r, &req) {
		return
	}
	if !validGrantID(req.Grant) || req.WindowUS <= 0 || req.Rows < 0 || req.Failed < 0 || req.Failed > req.Rows ||
		!validRunKey(req.Run) || req.Now.IsZero() {
		h.respond(w, http.StatusBadRequest, map[string]any{"error": "malformed refund"})
		return
	}
	err := h.reveal.Refund(r.Context(), revealstate.Refund{
		Grant: req.Grant, Window: time.Duration(req.WindowUS) * time.Microsecond, Slot: req.Slot,
		Rows: req.Rows, Export: req.Export, Run: req.Run, Failed: req.Failed, Now: req.Now,
	})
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
	if !validGrantID(req.Grant) || req.WindowUS <= 0 || req.Now.IsZero() {
		h.respond(w, http.StatusBadRequest, map[string]any{"error": "malformed request"})
		return
	}
	n, err := h.reveal.Used(r.Context(), req.Grant, time.Duration(req.WindowUS)*time.Microsecond, req.Now)
	if err != nil {
		h.log.Error("reveal state read failed", "error", err)
		h.respond(w, http.StatusServiceUnavailable, map[string]any{"error": "reveal state unavailable"})
		return
	}
	h.respond(w, http.StatusOK, map[string]any{"used": n})
}
