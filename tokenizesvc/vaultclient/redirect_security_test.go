package vaultclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/xogtatech/artio-custody/tokenizesvc/batch"
)

func TestStoreRedirectCannotForwardPANs(t *testing.T) {
	var reached atomic.Int64
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
	}))
	defer sink.Close()
	vault := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL, http.StatusTemporaryRedirect)
	}))
	defer vault.Close()
	c, err := New(Config{Endpoint: vault.URL, Credential: "synthetic-secret", AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	entries := []batch.VaultEntry{{PAN: []byte("4111111111111111")}}
	err = c.Store(context.Background(), entries)
	if err == nil || reached.Load() != 0 {
		t.Fatal("store redirect forwarded a PAN or reported success")
	}
	for _, b := range entries[0].PAN {
		if b != 0 {
			t.Fatal("PAN buffer was not cleared after refusal")
		}
	}
}
