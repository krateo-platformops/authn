package main

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every answer of every listener says that its type is meant as written:
// successes, errors and preflights, with CORS and without.
func TestEveryAnswerIsNoSniff(t *testing.T) {
	for _, corsOn := range []bool{true, false} {
		pub, in, ed, err := newListeners(testRouteOptions(t), testLogger(), corsOn, nil, 8082, 8090, 8092, "", nil)
		require.NoError(t, err)
		for listener, s := range map[string]*http.Server{"public": pub, "internal": in, "edge": ed} {
			srv := httptest.NewServer(s.Handler)
			seen := map[int]bool{}
			for _, q := range [][2]string{
				{http.MethodGet, "/strategies"},
				{http.MethodGet, "/health"},
				{http.MethodGet, "/.well-known/jwks.json"},
				{http.MethodGet, "/basic/login"},
				{http.MethodPost, "/strategies"},
				{http.MethodPost, "/logout"},
				{http.MethodPost, "/usernames/check"},
				{http.MethodGet, "/nowhere"},
				{http.MethodOptions, "/strategies"},
			} {
				req, err := http.NewRequest(q[0], srv.URL+q[1], nil)
				require.NoError(t, err)
				if q[0] == http.MethodOptions {
					req.Header.Set("Origin", "https://portal.example.com")
					req.Header.Set("Access-Control-Request-Method", http.MethodPost)
				}
				resp, err := srv.Client().Do(req)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				seen[resp.StatusCode] = true
				assert.Equal(t, []string{"nosniff"}, resp.Header.Values("X-Content-Type-Options"), "%s %v CORS %v: %d", listener, q, corsOn, resp.StatusCode)
			}
			srv.Close()
			assert.True(t, seen[http.StatusNotFound], listener)
			if listener != "internal" {
				assert.True(t, seen[http.StatusOK] && seen[http.StatusUnauthorized] && seen[http.StatusMethodNotAllowed], "%s: %v", listener, seen)
			}
		}
	}
}
