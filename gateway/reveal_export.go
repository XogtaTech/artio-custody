package gateway

import (
	"bytes"
	"context"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/xogtatech/artio-custody/gateway/reveal"
	"github.com/xogtatech/artio-ingest/artio-obs/reqid"
)

// Sealed bulk export under a workload identity: POST /v1/reveal/export.
//
// Card numbers in bulk do not leave through /v1/reveal/detokenize: a run is
// held there to the policy's bulk_above. Above it they leave as vaultsvc's
// sealed export (section 7): HPKE-sealed to the recipient's public key,
// approved, with a TTL. This route puts that export behind the same identity
// and grant as the reveal route. The grant must cover the purpose, the column
// and the class, and its volume window is charged with the whole export; the
// per-request ceiling, the rate and the per-run count do not apply, because
// an export is one request by design and its volume and approvals bound it.
//
// The approvals vaultsvc requires above its threshold come from the grant's
// approved_by, which is the reviewed grant file. The caller cannot supply
// them. The gateway calls vaultsvc with its own vault credential, and
// streams the sealed artifact back without holding it: what passes through
// is ciphertext only the recipient can open.

// MaxRevealExportBytes bounds an export request body: vaultsvc's own
// bound on /v1/export, a few million tokens.
const MaxRevealExportBytes = 128 << 20

// VaultExportDualApprovalAbove is vaultsvc's DefaultExportPolicy threshold:
// above this many rows an export needs two approvers other than the
// requester. vaultsvc enforces it; the gateway names it in its refusal.
const VaultExportDualApprovalAbove = 10_000

type revealExportRequest struct {
	Purpose       string   `json:"purpose"`
	Column        string   `json:"column"`
	Class         string   `json:"class"`
	QueryID       string   `json:"query_id"`
	Tokens        []string `json:"tokens"`
	RecipientKey  string   `json:"recipient_key"`
	RecipientName string   `json:"recipient_name"`
	TTLSeconds    int      `json:"ttl_seconds"`
}

func (g *Gateway) handleRevealExport(w http.ResponseWriter, r *http.Request) {
	a := g.newRevealAudit(r, reveal.OpExport)
	id, ok := a.identify(w)
	if !ok {
		return
	}
	malformed := func(msg string) {
		a.done(http.StatusBadRequest, reveal.OutcomeRefused, reveal.ReasonMalformed)
		g.revealFail(w, http.StatusBadRequest, msg, reveal.ReasonMalformed)
	}

	var req revealExportRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxRevealExportBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		malformed("malformed request body")
		return
	}
	a.ev.Requested = len(req.Tokens)
	if !reveal.CallerText(req.Column, reveal.MaxColumnLength) ||
		(req.QueryID != "" && !reveal.CallerText(req.QueryID, reveal.MaxLabelLength)) ||
		(req.RecipientName != "" && !reveal.CallerText(req.RecipientName, reveal.MaxLabelLength)) {
		malformed(fmt.Sprintf("column (up to %d bytes), query_id and recipient_name (up to %d) are printable text",
			reveal.MaxColumnLength, reveal.MaxLabelLength))
		return
	}
	a.ev.Purpose, a.ev.Column, a.ev.Class, a.ev.QueryID = req.Purpose, req.Column, req.Class, req.QueryID
	a.ev.RecipientLabel = req.RecipientName

	// Everything the caller could get wrong is checked before the grant is
	// charged.
	if len(req.Tokens) == 0 {
		malformed("an export names at least one token")
		return
	}
	seen := make(map[string]struct{}, len(req.Tokens))
	for i, t := range req.Tokens {
		t = strings.ToLower(t)
		if !wellFormedToken(t) {
			malformed(fmt.Sprintf("token at position %d is not a token", i))
			return
		}
		req.Tokens[i] = t
		seen[t] = struct{}{}
	}
	a.ev.Distinct = len(seen)
	recipientKey, ok := parseRecipientKey(req.RecipientKey)
	if !ok {
		malformed("recipient_key is not a hex MLKEM768-X25519 public key")
		return
	}
	// The recipient is the key, by its fingerprint, which the grant checks.
	// recipient_name is the caller's label for it and decides nothing.
	a.ev.Recipient = reveal.RecipientFingerprint(recipientKey)
	if req.TTLSeconds < 0 {
		malformed("ttl_seconds is negative")
		return
	}

	// The grant names the keys its exports may be sealed to; any other is
	// refused before anything is charged or fetched.
	spend, err := g.cfg.Reveal.AuthorizeSpend(r.Context(), id, reveal.Request{
		Purpose: req.Purpose, Column: req.Column, Class: req.Class, Rows: len(req.Tokens),
		Export: true, RecipientKey: recipientKey,
	})
	if err != nil {
		a.refused(w, err)
		return
	}
	grant := spend.Grant
	a.ev.Grant = grant
	// refund gives the grant back what an export that sealed nothing (or
	// sealed fewer rows than asked) did not reveal.
	refund := func(n int, failed bool) {
		if rerr := g.cfg.Reveal.Refund(r.Context(), spend, n, failed); rerr != nil {
			g.log.Error("reveal refund failed; the grant stays charged", "error", rerr, "request_id", a.ev.RequestID)
		}
	}

	resp, err := g.exportUpstream(r.Context(), req, g.cfg.Reveal.Approvers(grant))
	if err != nil {
		refund(len(req.Tokens), false)
		g.log.Error("reveal export failed", "error", err, "request_id", a.ev.RequestID)
		a.done(http.StatusBadGateway, reveal.OutcomeFailed, "upstream")
		g.revealFail(w, http.StatusBadGateway, "vault unavailable", "upstream")
		return
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden:
		refund(len(req.Tokens), false)
		// vaultsvc answers 403 for missing approvals and for its own
		// authorisation of the gateway (capability, ceiling, or a gateway
		// principal without vault:export:grant-approvals). Only the first
		// is the caller's to fix; the rest are this deployment's.
		var body struct {
			Error string `json:"error"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body)
		if strings.Contains(body.Error, "requires additional approval") {
			a.done(http.StatusForbidden, reveal.OutcomeRefused, reveal.ReasonApproval)
			g.respond(w, http.StatusForbidden, map[string]any{
				"error": fmt.Sprintf("export requires two approvers on the grant above %d rows",
					VaultExportDualApprovalAbove),
				"reason": reveal.ReasonApproval, "grant": grant,
			})
			return
		}
		g.log.Error("vaultsvc refused the gateway's export", "error", body.Error, "request_id", a.ev.RequestID)
		a.done(http.StatusBadGateway, reveal.OutcomeFailed, "upstream")
		g.revealFail(w, http.StatusBadGateway, "vault refused the gateway", "upstream")
		return
	case http.StatusBadRequest:
		refund(len(req.Tokens), true)
		a.done(http.StatusBadRequest, reveal.OutcomeRefused, reveal.ReasonMalformed)
		g.revealFail(w, http.StatusBadRequest, "export refused by the vault as malformed", reveal.ReasonMalformed)
		return
	default:
		refund(len(req.Tokens), false)
		g.log.Error("vaultsvc export answered", "status", resp.StatusCode, "request_id", a.ev.RequestID)
		a.done(http.StatusBadGateway, reveal.OutcomeFailed, "upstream")
		g.revealFail(w, http.StatusBadGateway, "vault unavailable", "upstream")
		return
	}

	// The artifact is streamed through, never held: the counts vaultsvc
	// knows only at the end follow as trailers.
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("Trailer", "X-Rows, X-Missing-Count")
	w.WriteHeader(http.StatusOK)
	_, cerr := io.Copy(w, resp.Body)

	rows, missing := resp.Trailer.Get("X-Rows"), resp.Trailer.Get("X-Missing-Count")
	if rows != "" {
		h.Set("X-Rows", rows)
	}
	if missing != "" {
		h.Set("X-Missing-Count", missing)
	}
	a.ev.Returned, _ = strconv.Atoi(rows)
	nMissing, _ := strconv.Atoi(missing)
	switch {
	case cerr != nil || rows == "":
		// The status is sent; a short body is what the caller sees, and
		// the envelope's own framing makes a truncated artifact fail to
		// open.
		g.log.Error("reveal export stream broke", "error", cerr, "request_id", a.ev.RequestID)
		a.done(http.StatusOK, reveal.OutcomeFailed, "stream")
	case nMissing > 0:
		// A token with no card behind it is a security event (section 7).
		// The artifact is well formed; the trailer and this line say it is
		// short. The missing rows were not revealed and are refunded.
		refund(nMissing, true)
		a.done(http.StatusOK, reveal.OutcomeFailed, "missing")
	default:
		a.done(http.StatusOK, reveal.OutcomeAllowed, "")
	}
}

// exportUpstream asks vaultsvc for the sealed export with the gateway's own
// vault credential.
func (g *Gateway) exportUpstream(ctx context.Context, req revealExportRequest, approvals []string) (*http.Response, error) {
	if approvals == nil {
		approvals = []string{}
	}
	body, err := json.Marshal(map[string]any{
		"tokens": req.Tokens, "recipient_key": req.RecipientKey,
		"recipient_name": req.RecipientName, "approvals": approvals,
		"ttl_seconds": req.TTLSeconds,
	})
	if err != nil {
		return nil, err
	}
	up, err := http.NewRequestWithContext(ctx, http.MethodPost,
		g.cfg.VaultUpstream+"/v1/export", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	up.Header.Set("Content-Type", "application/json")
	if g.cfg.VaultCredential != "" {
		up.Header.Set("Authorization", "Bearer "+g.cfg.VaultCredential)
	}
	reqid.SetHeader(up, reqid.FromContext(ctx))
	return g.stream.Do(up)
}

// parseRecipientKey accepts what vaultsvc accepts: a hex MLKEM768-X25519
// public key. A classical X25519 key is the wrong length and is refused.
func parseRecipientKey(s string) ([]byte, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) == 0 {
		return nil, false
	}
	if _, err = hpke.MLKEM768X25519().NewPublicKey(b); err != nil {
		return nil, false
	}
	return b, true
}
