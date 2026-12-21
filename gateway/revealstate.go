package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/xogtatech/artio-custody/gateway/reveal"
	"github.com/xogtatech/artio-ingest/artio-obs/reqid"
)

// vaultRevealState keeps the reveal policy's grant counters in vaultsvc's
// database, through POST /v1/reveal/state/charge and /used. The gateway holds
// no database connection of its own, by design; vaultsvc already has one, and
// the gateway already calls vaultsvc with its own credential. Every replica of
// the gateway charges the same rows, so a ceiling is one ceiling, and a
// restart of the gateway resets nothing.
//
// An error here is an error to the policy, which refuses: a ceiling that
// cannot be checked is not one.
type vaultRevealState struct{ g *Gateway }

func (s *vaultRevealState) call(ctx context.Context, path string, body any, into any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.g.cfg.VaultUpstream+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.g.cfg.VaultCredential != "" {
		req.Header.Set("Authorization", "Bearer "+s.g.cfg.VaultCredential)
	}
	reqid.SetHeader(req, reqid.FromContext(ctx))
	resp, err := s.g.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("vaultsvc %s answered %d", path, resp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 4096))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("vaultsvc %s: %w", path, err)
	}
	return nil
}

func (s *vaultRevealState) Charge(ctx context.Context, c reveal.Charge) (reveal.Outcome, error) {
	var out struct {
		Refused      string `json:"refused"`
		RetryAfterUS int64  `json:"retry_after_us"`
	}
	body := map[string]any{
		"grant": c.Grant, "rows": c.Rows, "max": c.Max, "window_us": c.Window.Microseconds(),
		"rate": c.Rate, "burst": c.Burst, "bulk_above": c.BulkAbove, "now": c.Now.UTC(),
	}
	if c.Run != "" {
		body["run"], body["run_expires"] = c.Run, c.RunExpires.UTC()
	}
	if err := s.call(ctx, "/v1/reveal/state/charge", body, &out); err != nil {
		return reveal.Outcome{}, err
	}
	switch out.Refused {
	case "", reveal.RefusedVolume, reveal.RefusedRate, reveal.RefusedBulk:
	default:
		return reveal.Outcome{}, fmt.Errorf("vaultsvc reveal state refused %q", out.Refused)
	}
	return reveal.Outcome{Refused: out.Refused, RetryAfter: time.Duration(out.RetryAfterUS) * time.Microsecond}, nil
}

func (s *vaultRevealState) Used(ctx context.Context, grant string, window time.Duration, now time.Time) (int64, error) {
	var out struct {
		Used int64 `json:"used"`
	}
	err := s.call(ctx, "/v1/reveal/state/used", map[string]any{
		"grant": grant, "window_us": window.Microseconds(), "now": now.UTC(),
	}, &out)
	return out.Used, err
}
