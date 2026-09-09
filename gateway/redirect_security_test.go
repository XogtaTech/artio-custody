package gateway_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestUpstreamRedirectCannotExportPANs(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(code), func(t *testing.T) {
			var reached atomic.Int64
			sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reached.Add(1)
				fmt.Fprint(w, `{"tokens":["synthetic-token"]}`)
			}))
			defer sink.Close()
			redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, sink.URL, code)
			}))
			defer redirect.Close()
			u := &upstreams{tokenizeSrv: redirect, vaultSrv: redirect}
			srv := newGateway(t, u, 0, fullPrincipals())
			status, _, _ := post(t, srv, "/v1/lookup", "lookup-only-credential-aaaaaa",
				map[string]any{"pans": []string{"4111111111111111"}})
			if status != http.StatusBadGateway || reached.Load() != 0 {
				t.Fatal("gateway followed an upstream redirect instead of failing closed")
			}
		})
	}
}
