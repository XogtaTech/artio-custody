package gateway

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xogtatech/artio-custody/gateway/reveal"
	"github.com/xogtatech/artio-ingest/artio-obs/reqid"
)

// Authorised reads: POST /v1/reveal/detokenize.
//
// The point-lookup route, /v1/detokenize, serves an application holding a
// static credential and a capability. This one serves an engine (artio-etl, a
// Spark job, a notebook) that holds no vault credential at all. It proves who
// it is with a short-lived workload identity token, names a purpose, a column
// and a class, and is allowed only when a grant in the reveal policy covers
// all of them (artio-ingest ADR 0004). The grant carries what section 13 asks
// of every detokenize grant (CDE attestation, a per-request ceiling, a rate)
// plus a purpose, a volume ceiling per window and an expiry.
//
// The gateway still holds no key. It fetches from vaultsvc with its own vault
// credential, as /v1/detokenize does, in batches no larger than that
// principal's ceiling; vaultsvc authorises and audits each fetch itself, and
// the request id joins its lines to the reveal line written here.

// DefaultRevealUpstreamBatch is how many tokens one vaultsvc fetch carries.
// It must not exceed the gateway principal's MaxRows in vaultsvc, which is
// 1,000 in the test environment.
const DefaultRevealUpstreamBatch = 1000

// DefaultRevealUpstreamConcurrency is how many of those fetches run at once
// for one reveal request.
const DefaultRevealUpstreamConcurrency = 4

type revealRequest struct {
	Purpose string   `json:"purpose"`
	Column  string   `json:"column"`
	Class   string   `json:"class"`
	QueryID string   `json:"query_id"`
	Tokens  []string `json:"tokens"`
}

type vaultFetchResponse struct {
	Entries []struct {
		Token string `json:"token"`
		PAN   string `json:"pan"`
	} `json:"entries"`
	Missing []string `json:"missing"`
}

func (g *Gateway) handleReveal(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	ev := reveal.Event{
		Time: start, Remote: r.RemoteAddr,
		RequestID: reqid.FromContext(r.Context()),
	}
	done := func(status int, outcome, reason string) {
		ev.Status, ev.Outcome, ev.Reason = status, outcome, reason
		ev.Duration = time.Since(start)
		reveal.Record(r.Context(), g.log, ev)
		g.m.record(AuditEvent{Principal: ev.Principal, Capability: CapReveal,
			Path: r.URL.Path, Rows: ev.Requested, Status: status})
	}

	bearer, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	id, err := g.cfg.Reveal.Verifier.Verify(strings.TrimSpace(bearer))
	if err != nil {
		g.log.Warn("reveal identity refused", "error", err, "remote", r.RemoteAddr)
		done(http.StatusUnauthorized, reveal.OutcomeRefused, reveal.ReasonIdentity)
		g.revealFail(w, http.StatusUnauthorized, "unauthenticated", reveal.ReasonIdentity)
		return
	}
	ev.Principal, ev.Issuer, ev.Job, ev.RunID = id.Subject, id.Issuer, id.Job, id.RunID

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxRequestBytes))
	var req revealRequest
	if err == nil {
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		err = dec.Decode(&req)
	}
	if err != nil {
		done(http.StatusBadRequest, reveal.OutcomeRefused, reveal.ReasonMalformed)
		g.revealFail(w, http.StatusBadRequest, "malformed request body", reveal.ReasonMalformed)
		return
	}
	ev.Purpose, ev.Column, ev.Class, ev.QueryID = req.Purpose, req.Column, req.Class, req.QueryID
	ev.Requested = len(req.Tokens)

	// Every token must be one before anything is charged: a malformed token is
	// the caller's mistake and must not spend its grant.
	// vaultsvc answers in lower case, so the tokens are looked up that way.
	norm := make([]string, len(req.Tokens))
	distinct := make([]string, 0, len(req.Tokens))
	seen := make(map[string]struct{}, len(req.Tokens))
	for i, t := range req.Tokens {
		t = strings.ToLower(t)
		norm[i] = t
		if !wellFormedToken(t) {
			done(http.StatusBadRequest, reveal.OutcomeRefused, reveal.ReasonMalformed)
			g.revealFail(w, http.StatusBadRequest,
				fmt.Sprintf("token at position %d is not a token", i), reveal.ReasonMalformed)
			return
		}
		if _, dup := seen[t]; !dup {
			seen[t] = struct{}{}
			distinct = append(distinct, t)
		}
	}
	ev.Distinct = len(distinct)

	grant, err := g.cfg.Reveal.Authorize(id, reveal.Request{
		Purpose: req.Purpose, Column: req.Column, Class: req.Class, Rows: len(req.Tokens),
	})
	if err != nil {
		var ref *reveal.Refusal
		if !errors.As(err, &ref) {
			ref = &reveal.Refusal{Reason: reveal.ReasonNoGrant}
		}
		ev.Grant = ref.Grant
		status := http.StatusForbidden
		switch ref.Reason {
		case reveal.ReasonRate:
			status = http.StatusTooManyRequests
			if ref.RetryAfter > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(int(ref.RetryAfter/time.Second)+1))
			}
		case reveal.ReasonMalformed:
			status = http.StatusBadRequest
		}
		done(status, reveal.OutcomeRefused, ref.Reason)
		msg := "reveal refused"
		if ref.Detail != "" {
			msg += ": " + ref.Detail
		}
		g.revealFail(w, status, msg, ref.Reason)
		return
	}
	ev.Grant = grant

	pans, missing, err := g.fetchForReveal(r.Context(), distinct)
	switch {
	case err != nil:
		g.log.Error("reveal fetch failed", "error", err, "request_id", ev.RequestID)
		done(http.StatusBadGateway, reveal.OutcomeFailed, "upstream")
		g.revealFail(w, http.StatusBadGateway, "vault unavailable", "upstream")
		return
	case missing > 0:
		// A token with no card behind it is a security event (section 7), and
		// a partial answer is never handed on as complete.
		ev.Returned = len(pans)
		done(http.StatusUnprocessableEntity, reveal.OutcomeFailed, "missing")
		g.respond(w, http.StatusUnprocessableEntity, map[string]any{
			"error": fmt.Sprintf("%d tokens are not in the vault", missing), "reason": "missing",
		})
		return
	}

	values := make([]string, len(norm))
	for i, t := range norm {
		values[i] = pans[t]
	}
	ev.Returned = len(values)
	done(http.StatusOK, reveal.OutcomeAllowed, "")
	g.respond(w, http.StatusOK, map[string]any{"values": values})
}

// fetchForReveal resolves distinct tokens through vaultsvc's fetch, in
// batches its gateway principal allows, a few at once.
func (g *Gateway) fetchForReveal(ctx context.Context, tokens []string) (map[string]string, int, error) {
	size := g.cfg.RevealUpstreamBatch
	if size <= 0 {
		size = DefaultRevealUpstreamBatch
	}
	conc := g.cfg.RevealUpstreamConcurrency
	if conc <= 0 {
		conc = DefaultRevealUpstreamConcurrency
	}
	out := make(map[string]string, len(tokens))
	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		firstErr error
		missing  int
	)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	sem := make(chan struct{}, conc)
	for lo := 0; lo < len(tokens); lo += size {
		hi := min(lo+size, len(tokens))
		wg.Add(1)
		sem <- struct{}{}
		go func(chunk []string) {
			defer wg.Done()
			defer func() { <-sem }()
			resp, miss, err := g.fetchChunk(ctx, chunk)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
					cancel()
				}
				return
			}
			missing += miss
			for _, e := range resp {
				out[e[0]] = e[1]
			}
		}(tokens[lo:hi])
	}
	wg.Wait()
	return out, missing, firstErr
}

func (g *Gateway) fetchChunk(ctx context.Context, chunk []string) ([][2]string, int, error) {
	body, err := json.Marshal(map[string]any{"tokens": chunk})
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		g.cfg.VaultUpstream+"/v1/fetch", bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if g.cfg.VaultCredential != "" {
		req.Header.Set("Authorization", "Bearer "+g.cfg.VaultCredential)
	}
	reqid.SetHeader(req, reqid.FromContext(ctx))
	resp, err := g.http.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusUnprocessableEntity {
		return nil, 0, fmt.Errorf("vaultsvc fetch answered %d", resp.StatusCode)
	}
	var fr vaultFetchResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxRequestBytes)).Decode(&fr); err != nil {
		return nil, 0, fmt.Errorf("vaultsvc fetch response: %w", err)
	}
	out := make([][2]string, len(fr.Entries))
	for i, e := range fr.Entries {
		out[i] = [2]string{e.Token, e.PAN}
	}
	miss := len(fr.Missing)
	if resp.StatusCode == http.StatusUnprocessableEntity && miss == 0 {
		miss = len(chunk) - len(fr.Entries)
	}
	return out, miss, nil
}

// wellFormedToken is token.Parse's check, without importing the token
// package's key-adjacent neighbours: sixteen hex characters, not all zero.
func wellFormedToken(s string) bool {
	if len(s) != 16 {
		return false
	}
	var b [8]byte
	if _, err := hex.Decode(b[:], []byte(s)); err != nil {
		return false
	}
	return b != [8]byte{}
}

func (g *Gateway) revealFail(w http.ResponseWriter, status int, msg, reason string) {
	g.respond(w, status, map[string]any{"error": msg, "reason": reason})
}
