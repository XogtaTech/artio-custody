package gateway_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-custody/gateway/reveal"
)

// numbered sends a reveal with the number its client gave it.
func numbered(t *testing.T, s revealSetup, token, number string, body map[string]any) (int, map[string]any) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, s.srv.URL+"/v1/reveal/detokenize", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	if number != "" {
		req.Header.Set(reveal.BatchHeader, number)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(data, &out)
	return resp.StatusCode, out
}

func (s revealSetup) charged(t *testing.T, grant string) int64 {
	t.Helper()
	n, err := s.vault.state.Used(t.Context(), grant, reveal.DefaultWindow, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// An answer that did not arrive is asked for again under the same number. The
// grant is charged once and the values come; nothing else may travel on that
// number: not other values, not another use, and not another run.
func TestRevealAskedAgainIsChargedOnce(t *testing.T) {
	s := newRevealGateway(t, 100, 10)
	id := identityToken(t, "payments/recon")
	body := revealBody(tok(1), tok(2), tok(3))
	var grant string
	for try := 1; try <= 3; try++ {
		status, out := numbered(t, s, id, "n-1", body)
		if status != http.StatusOK || len(out["values"].([]any)) != 3 {
			t.Fatalf("try %d: %d %v", try, status, out)
		}
		grant = s.auditLines(t)[try-1]["grant"].(string)
		if got := s.charged(t, grant); got != 3 {
			t.Fatalf("try %d: the grant is charged %d, want 3", try, got)
		}
		if got := s.auditLines(t)[try-1]["repeat"]; got != (try > 1) {
			t.Errorf("try %d: the audit says repeat %v", try, got)
		}
	}
	for name, ask := range map[string]func() (int, map[string]any){
		"other values":       func() (int, map[string]any) { return numbered(t, s, id, "n-1", revealBody(tok(4), tok(5), tok(6))) },
		"the values swapped": func() (int, map[string]any) { return numbered(t, s, id, "n-1", revealBody(tok(2), tok(1), tok(3))) },
		"another number":     func() (int, map[string]any) { return numbered(t, s, id, "n-2", body) },
		"no number":          func() (int, map[string]any) { return numbered(t, s, id, "", body) },
		"another run": func() (int, map[string]any) {
			return numbered(t, s, identityTokenForRun(t, "payments/recon", "run-43"), "n-1", body)
		},
	} {
		before := s.charged(t, grant)
		if status, out := ask(); status != http.StatusOK {
			t.Fatalf("%s: %d %v", name, status, out)
		}
		lines := s.auditLines(t)
		if got := s.charged(t, grant) - before; got != 3 || lines[len(lines)-1]["repeat"] != false {
			t.Errorf("%s: charged %d, want 3; the audit says repeat %v", name, got, lines[len(lines)-1]["repeat"])
		}
	}
	// A new token of the same run is the same run.
	before := s.charged(t, grant)
	if status, _ := numbered(t, s, identityToken(t, "payments/recon"), "n-1", body); status != http.StatusOK || s.charged(t, grant) != before {
		t.Errorf("a renewed token: %d, charged %d more", status, s.charged(t, grant)-before)
	}
}

// A request that failed was given back, so the next try of it is charged, and
// one that fails again is given back again: nothing is free and nothing lost.
func TestRevealAskedAgainAfterAFailure(t *testing.T) {
	s := newRevealGateway(t, 100, 10)
	id := identityToken(t, "payments/recon")
	body := revealBody(tok(1), tok(999))
	for try := 1; try <= 2; try++ {
		if status, out := numbered(t, s, id, "n-1", body); status != http.StatusUnprocessableEntity {
			t.Fatalf("try %d: %d %v", try, status, out)
		}
		grant := s.auditLines(t)[try-1]["grant"].(string)
		if got := s.charged(t, grant); got != 0 {
			t.Fatalf("try %d: %d charged for nothing", try, got)
		}
	}
	s.vault.mu.Lock()
	s.vault.cards[tok(999)] = "4111111111199999"
	s.vault.mu.Unlock()
	if status, out := numbered(t, s, id, "n-1", body); status != http.StatusOK {
		t.Fatalf("%d %v", status, out)
	}
	if got := s.charged(t, s.auditLines(t)[2]["grant"].(string)); got != 2 {
		t.Fatalf("%d charged, want 2", got)
	}
}

// A number that is none is the caller's mistake, and spends nothing.
func TestRevealNumberThatIsNone(t *testing.T) {
	s := newRevealGateway(t, 100, 10)
	status, out := numbered(t, s, identityToken(t, "payments/recon"), strings.Repeat("n", 129), revealBody(tok(1)))
	if status != http.StatusBadRequest || out["reason"] != reveal.ReasonMalformed {
		t.Fatalf("%d %v", status, out)
	}
}
