package gateway

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/xogtatech/artio-ingest/artio-obs/health"
	"github.com/xogtatech/artio-ingest/artio-obs/metrics"
)

// gatewayMetrics are the counters the gateway keeps beyond the generic HTTP
// ones: rows, because section 7 sizes everything by rows and a request
// count alone hides a 10M-row batch behind a 10-row one; and outcomes by
// capability, because "how often is detokenize refused" is a question an
// assessor asks.
type gatewayMetrics struct {
	requests *metrics.CounterVec
	rows     *metrics.CounterVec
	inFloor  *metrics.HistogramVec
}

func newGatewayMetrics(reg *metrics.Registry) *gatewayMetrics {
	return &gatewayMetrics{
		requests: reg.NewCounter("gateway_requests_total",
			"Gateway requests by path, capability and status code.", "path", "capability", "code"),
		rows: reg.NewCounter("gateway_rows_total",
			"PANs or tokens carried through the gateway, by path.", "path"),
		inFloor: reg.NewHistogram("gateway_upstream_seconds",
			"Time spent in the upstream call before any timing floor is applied.", nil, "path"),
	}
}

func (m *gatewayMetrics) record(ev AuditEvent) {
	if m == nil {
		return
	}
	m.requests.With(ev.Path, string(ev.Capability), strconv.Itoa(ev.Status)).Inc()
	if ev.Rows > 0 {
		m.rows.With(ev.Path).Add(float64(ev.Rows))
	}
	m.inFloor.With(ev.Path).Observe(ev.Duration.Seconds())
}

// Readiness returns the checks an orchestrator should consult before
// sending traffic: each upstream must answer its liveness probe.
//
// The report deliberately carries no detail. Readiness is served on the
// admin listener, but this is still the process that faces the outside,
// and "which internal service is down" is not something to say to anyone
// who can reach a port. A component is up or it is not.
func (g *Gateway) Readiness() *health.Checker {
	c := health.New()
	c.Add("tokenize", g.upstreamCheck(g.cfg.TokenizeUpstream))
	c.Add("vault", g.upstreamCheck(g.cfg.VaultUpstream))
	return c
}

var errUpstreamDown = errors.New("unavailable")

func (g *Gateway) upstreamCheck(base string) health.Check {
	return func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/live", nil)
		if err != nil {
			return errUpstreamDown
		}
		resp, err := g.http.Do(req)
		if err != nil {
			g.log.Debug("upstream liveness", "upstream", base, "error", err)
			return errUpstreamDown
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			g.log.Debug("upstream liveness", "upstream", base, "status", resp.StatusCode)
			return fmt.Errorf("%w", errUpstreamDown)
		}
		return nil
	}
}
