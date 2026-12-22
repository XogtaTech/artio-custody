package vaultsvc_test

import (
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/vaultsvc"
	"github.com/xogtatech/artio-custody/vaultsvc/revealstate"
)

// Two vaultsvc replicas over one database serve the gateway's reveal
// counters: a charge on one is seen by the other, the ceiling is one ceiling,
// and only a principal holding vault:reveal-state may touch them.
func TestRevealStateRoutesShareOneDatabase(t *testing.T) {
	pool := newPool(t)
	v := newVault(t, pool)
	principals := map[string]vaultsvc.Principal{
		"gw-cred":    {Name: "gateway", Capabilities: []vaultsvc.Capability{vaultsvc.CapRevealState}},
		"fetch-cred": {Name: "app", Capabilities: []vaultsvc.Capability{vaultsvc.CapFetch}, CDEAttested: true, MaxRows: 10},
	}
	replica := func() *httptest.Server {
		auth, err := vaultsvc.NewStaticAuthorizer(principals)
		if err != nil {
			t.Fatal(err)
		}
		h, err := vaultsvc.NewHandler(v, auth, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		st, err := revealstate.New(pool)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Ping(t.Context()); err != nil {
			t.Fatal(err)
		}
		h.SetRevealState(st)
		srv := httptest.NewServer(h.Routes())
		t.Cleanup(srv.Close)
		return srv
	}
	a, b := replica(), replica()
	now := time.Now().UTC().Format(time.RFC3339Nano)
	charge := func(rows int) map[string]any {
		return map[string]any{"grant": "recon", "rows": rows, "max": 100, "window_us": time.Hour.Microseconds(), "now": now,
			"clear_max": 1000, "max_failed": 1000}
	}

	status, out := post(t, a, "/v1/reveal/state/charge", "gw-cred", charge(60))
	if status != 200 || out["refused"] != "" {
		t.Fatalf("a: %d %v", status, out)
	}
	slot, slotLen := out["slot"], out["slot_len"]
	// A charge that revealed nothing is refunded, on another replica.
	if status, out := post(t, a, "/v1/reveal/state/charge", "gw-cred", charge(30)); status != 200 || out["refused"] != "" {
		t.Fatalf("a, second: %d %v", status, out)
	}
	if status, out := post(t, b, "/v1/reveal/state/refund", "gw-cred", map[string]any{
		"grant": "recon", "window_us": time.Hour.Microseconds(), "slot": slot, "slot_len": slotLen, "rows": 30, "failed": 30, "now": now,
	}); status != 200 || out["refunded"] != true {
		t.Fatalf("b, refund: %d %v", status, out)
	}
	if status, out := post(t, b, "/v1/reveal/state/charge", "gw-cred", charge(41)); status != 200 || out["refused"] != "volume" {
		t.Fatalf("b above the shared ceiling: %d %v", status, out)
	}
	if status, out := post(t, b, "/v1/reveal/state/used", "gw-cred",
		map[string]any{"grant": "recon", "window_us": time.Hour.Microseconds(), "now": now}); status != 200 || out["used"] != 60.0 {
		t.Fatalf("b used: %d %v", status, out)
	}

	for name, c := range map[string]struct {
		cred   string
		body   map[string]any
		status int
	}{
		"no credential":      {"", charge(1), http.StatusUnauthorized},
		"no capability":      {"fetch-cred", charge(1), http.StatusForbidden},
		"unknown field":      {"gw-cred", map[string]any{"grant": "recon", "rows": 1, "max": 1, "window_us": 1, "now": now, "x": 1}, http.StatusBadRequest},
		"no clear ceiling":   {"gw-cred", map[string]any{"grant": "recon", "rows": 1, "max": 1, "window_us": 1, "now": now, "max_failed": 1}, http.StatusBadRequest},
		"no failure ceiling": {"gw-cred", map[string]any{"grant": "recon", "rows": 1, "max": 1, "window_us": 1, "now": now, "clear_max": 1}, http.StatusBadRequest},
		"no window":          {"gw-cred", map[string]any{"grant": "recon", "rows": 1, "max": 1, "now": now}, http.StatusBadRequest},
		"run key not a hash": {"gw-cred", map[string]any{"grant": "recon", "rows": 1, "max": 1, "window_us": 1, "now": now, "run": "issuer/run-7"}, http.StatusBadRequest},
	} {
		if status, out := post(t, a, "/v1/reveal/state/charge", c.cred, c.body); status != c.status {
			t.Errorf("%s: %d %v, want %d", name, status, out, c.status)
		}
	}
}

// Without a store the routes refuse, so a gateway fails closed.
func TestRevealStateRoutesWithoutAStore(t *testing.T) {
	v := newVault(t, newPool(t))
	srv := newTestServer(t, v, map[string]vaultsvc.Principal{
		"gw-cred": {Name: "gateway", Capabilities: []vaultsvc.Capability{vaultsvc.CapRevealState}},
	})
	status, _ := post(t, srv, "/v1/reveal/state/charge", "gw-cred",
		map[string]any{"grant": "recon", "rows": 1, "max": 1, "window_us": 1, "now": time.Now().Format(time.RFC3339Nano)})
	if status != http.StatusServiceUnavailable {
		t.Fatalf("status %d", status)
	}
}

// A window_us above revealstate.MaxWindow is refused by name on every route,
// before it is converted: 18446744073709552 microseconds is 384 ns once
// multiplied into a time.Duration, and was charged as a window of one slot.
func TestRevealStateRefusesAnOverlongWindow(t *testing.T) {
	pool := newPool(t)
	v := newVault(t, pool)
	auth, err := vaultsvc.NewStaticAuthorizer(map[string]vaultsvc.Principal{
		"gw-cred": {Name: "gateway", Capabilities: []vaultsvc.Capability{vaultsvc.CapRevealState}},
	})
	if err != nil {
		t.Fatal(err)
	}
	h, err := vaultsvc.NewHandler(v, auth, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	st, err := revealstate.New(pool)
	if err != nil {
		t.Fatal(err)
	}
	h.SetRevealState(st)
	a := httptest.NewServer(h.Routes())
	t.Cleanup(a.Close)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, us := range []int64{revealstate.MaxWindow.Microseconds() + 1, 18446744073709552, math.MaxInt64} {
		for path, body := range map[string]map[string]any{
			"/v1/reveal/state/charge": {"grant": "wrap", "rows": 1, "max": 10, "window_us": us, "now": now,
				"clear_max": 10, "max_failed": 10},
			"/v1/reveal/state/refund": {"grant": "wrap", "window_us": us, "slot": 1, "slot_len": 1, "rows": 1, "now": now},
			"/v1/reveal/state/used":   {"grant": "wrap", "window_us": us, "now": now},
		} {
			status, out := post(t, a, path, "gw-cred", body)
			if status != http.StatusBadRequest || out["error"] != revealstate.ErrWindowTooLong.Error() {
				t.Errorf("%s window_us %d: %d %v; want 400 %q", path, us, status, out, revealstate.ErrWindowTooLong)
			}
		}
	}
	// MaxWindow itself is a window.
	status, out := post(t, a, "/v1/reveal/state/charge", "gw-cred", map[string]any{"grant": "wrap", "rows": 1, "max": 10,
		"window_us": revealstate.MaxWindow.Microseconds(), "now": now, "clear_max": 10, "max_failed": 10})
	if status != 200 || out["refused"] != "" {
		t.Fatalf("a window of MaxWindow: %d %v", status, out)
	}
	// A refund names the slot its charge was made in.
	if status, out := post(t, a, "/v1/reveal/state/refund", "gw-cred", map[string]any{"grant": "wrap",
		"window_us": revealstate.MaxWindow.Microseconds(), "slot": out["slot"], "rows": 1, "now": now}); status != http.StatusBadRequest {
		t.Fatalf("a refund with no slot_len: %d %v", status, out)
	}
}
