package gateway_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/xogtatech/artio-custody/gateway"
	"github.com/xogtatech/artio-ingest/artio-obs/metrics"
	"github.com/xogtatech/artio-ingest/artio-obs/reqid"
	"github.com/xogtatech/artio-ingest/artio-obs/trace"
)

type memExporter struct {
	mu    sync.Mutex
	spans []*trace.Span
}

func (m *memExporter) Export(_ context.Context, s []*trace.Span) error {
	m.mu.Lock()
	m.spans = append(m.spans, s...)
	m.mu.Unlock()
	return nil
}

// The request id already joined the gateway's audit to the vault's. The
// trace has to make the same journey, and the metrics have to count rows
// rather than requests, or a 10M-row batch looks like a 10-row one.
func TestGatewayCarriesTheTraceToUpstreamsAndCountsRows(t *testing.T) {
	var mu sync.Mutex
	var seenTrace, seenReqID []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenTrace = append(seenTrace, r.Header.Get(trace.Traceparent))
		seenReqID = append(seenReqID, r.Header.Get(reqid.Header))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"tokens": []string{"a1b2c3d4e5f60718", "a1b2c3d4e5f60719"}})
	}))
	defer up.Close()

	reg := metrics.NewRegistry()
	exp := &memExporter{}
	tp := trace.New("gateway", exp)
	auth, _ := gateway.NewStaticAuthenticator(fullPrincipals())
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	gw, err := gateway.New(gateway.Config{
		AllowLoopbackHTTP: true, // httptest upstreams are http on 127.0.0.1
		TokenizeUpstream:  up.URL, VaultUpstream: up.URL,
		TokenizeCredential: tokenizeCred, VaultCredential: vaultCred,
		Logger: quiet, Metrics: reg, Tracer: tp,
	}, auth, gateway.NewSlogAuditor(quiet))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(gw.Routes())
	defer srv.Close()

	body, _ := json.Marshal(map[string]any{"pans": []string{"4111111111111111", "5555555555554444"}})
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/v1/tokenize", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer tokenize-credential-bbbbbbbbb")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(trace.Traceparent, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	req.Header.Set(reqid.Header, "0123456789abcdef0123456789abcdef")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	tp.Shutdown(context.Background())

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if len(seenTrace) != 1 {
		t.Fatalf("upstream called %d times", len(seenTrace))
	}
	sc, ok := trace.Parse(seenTrace[0])
	if !ok || sc.TraceID.String() != "4bf92f3577b34da6a3ce929d0e0e4736" {
		t.Fatalf("upstream saw traceparent %q; the caller's trace was not continued", seenTrace[0])
	}
	if seenReqID[0] != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("upstream saw request id %q", seenReqID[0])
	}
	if len(exp.spans) != 2 {
		t.Fatalf("%d spans exported, want a server span and a client span", len(exp.spans))
	}
	out := reg.String()
	for _, line := range []string{
		`gateway_rows_total{path="/v1/tokenize"} 2`,
		`gateway_requests_total{path="/v1/tokenize",capability="api:tokenize",code="200"} 1`,
		`http_requests_total{method="POST",route="POST /v1/tokenize",code="200"} 1`,
	} {
		if !strings.Contains(out, line+"\n") {
			t.Errorf("missing %q in\n%s", line, out)
		}
	}
}

func TestReadinessNamesADownUpstreamWithoutSayingWhy(t *testing.T) {
	alive := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/live" {
			t.Errorf("readiness probed %s, not /live", r.URL.Path)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer alive.Close()
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()

	auth, _ := gateway.NewStaticAuthenticator(fullPrincipals())
	gw, err := gateway.New(gateway.Config{
		AllowLoopbackHTTP: true, // httptest upstreams are http on 127.0.0.1
		TokenizeUpstream:  alive.URL, VaultUpstream: dead.URL,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}, auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	gw.Readiness().Ready().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("code %d body %s", rec.Code, rec.Body.String())
	}
	var rep struct {
		Ready      bool `json:"ready"`
		Components map[string]struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		} `json:"components"`
		Because []string `json:"not_ready_because"`
	}
	json.Unmarshal(rec.Body.Bytes(), &rep)
	if rep.Ready || !rep.Components["tokenize"].OK || rep.Components["vault"].OK {
		t.Fatalf("report %s", rec.Body.String())
	}
	if len(rep.Because) != 1 || rep.Because[0] != "vault" {
		t.Fatalf("because %v", rep.Because)
	}
	if e := rep.Components["vault"].Error; e != "unavailable" {
		t.Fatalf("the gateway said %q about an internal upstream; it should say only that it is unavailable", e)
	}
	if strings.Contains(rec.Body.String(), dead.URL) {
		t.Fatal("an upstream address leaked into the readiness body")
	}
}
