package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A refusal is not obliged to be JSON.
//
// The engine answers in JSON, but a proxy or a load balancer in front of it
// does not: a 429 or a 503 from that layer is HTML or plain text. Decoding the
// body before looking at the status reported those as a JSON parse error, which
// names the parser and sends whoever reads it to look at the wrong component.
// This is the case that took an hour to diagnose from the other side.
func TestANonJSONRefusalNamesTheStatusNotTheParser(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("<html><body>429 Too Many Requests</body></html>"))
	}))
	defer srv.Close()

	_, err := postBatch(context.Background(), srv.Client(), srv.URL, "", 0, []string{"4111111111111111"})
	if err == nil {
		t.Fatal("expected a refusal")
	}
	if strings.Contains(err.Error(), "decoding") {
		t.Fatalf("error blames the parser: %v", err)
	}
	var e *engineError
	if !errors.As(err, &e) || e.status != http.StatusTooManyRequests {
		t.Fatalf("status not carried: %v", err)
	}
	if !retryable(err) {
		t.Fatal("a 429 should be retryable")
	}
}

// "Not now" and "not ever" get different treatment. Retrying a rejected
// credential forever would turn a clear failure into a run that never ends.
func TestRetryableSeparatesOverloadFromRefusal(t *testing.T) {
	for status, want := range map[int]bool{
		http.StatusTooManyRequests:     true,
		http.StatusServiceUnavailable:  true,
		http.StatusInternalServerError: true,
		http.StatusBadGateway:          true,
		http.StatusBadRequest:          false,
		http.StatusUnauthorized:        false,
		http.StatusForbidden:           false,
	} {
		if got := retryable(&engineError{status: status}); got != want {
			t.Errorf("status %d: retryable=%v, want %v", status, got, want)
		}
	}
}

// The property that makes retrying safe at all: a file is one pass with no
// resume, so a batch that fails discards every batch before it. Resending is
// safe because the engine resolves a PAN it has already seen to the token it
// already assigned.
func TestABatchSurvivesAStallAndReturnsItsTokens(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tokens":["ea01f46dd95d3094"]}`))
	}))
	defer srv.Close()

	tokens, err := postBatchRetrying(context.Background(), srv.Client(), srv.URL, "",
		7, []string{"4111111111111111"}, 6, time.Millisecond, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("gave up on a recoverable stall: %v", err)
	}
	if len(tokens) != 1 || tokens[0] != "ea01f46dd95d3094" {
		t.Fatalf("tokens = %v", tokens)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("engine called %d times, want 3", got)
	}
}

// A stall long enough to exhaust the attempts is an operational problem
// somebody has to see, so it fails rather than waiting forever — and the error
// says which batch, so the operator knows how far the file got.
func TestGivingUpNamesTheBatchAndTheAttempts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	_, err := postBatchRetrying(context.Background(), srv.Client(), srv.URL, "",
		41, []string{"4111111111111111"}, 3, time.Millisecond, 2*time.Millisecond)
	if err == nil {
		t.Fatal("expected failure")
	}
	for _, want := range []string{"batch 41", "3 attempt"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error %q does not mention %q", err, want)
		}
	}
}

// A credential the engine rejects must fail at once. Backing off six times on a
// 401 wastes the operator's time and hides the cause.
func TestARejectedCredentialIsNotRetried(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unknown credential"}`))
	}))
	defer srv.Close()

	_, err := postBatchRetrying(context.Background(), srv.Client(), srv.URL, "bad",
		0, []string{"4111111111111111"}, 6, time.Millisecond, time.Millisecond)
	if err == nil {
		t.Fatal("expected failure")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("engine called %d times for a 401, want 1", got)
	}
	if !strings.Contains(err.Error(), "unknown credential") {
		t.Fatalf("engine's own message lost: %v", err)
	}
}
