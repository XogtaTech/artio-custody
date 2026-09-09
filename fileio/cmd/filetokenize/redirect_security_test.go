package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTokenizeClientRejectsRedirect(t *testing.T) {
	var reached atomic.Int64
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
	}))
	defer sink.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL, http.StatusTemporaryRedirect)
	}))
	defer origin.Close()
	c, err := buildClient(time.Second, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Post(origin.URL, "application/json", strings.NewReader(`{"pans":["4111111111111111"]}`))
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil || reached.Load() != 0 {
		t.Fatal("tokenization request followed a redirect")
	}
}
