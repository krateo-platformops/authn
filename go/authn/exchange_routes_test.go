package main

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/exchange"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

func exchangeRoutes(t *testing.T, cfg *exchange.Config) []routes.Route {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	healthy := int32(1)
	all, err := buildRoutes(routeOptions{
		RestConfig: &rest.Config{Host: fakeAPIServer(t).URL}, Generator: &mintCounter{},
		PrivateKey: key, KeyID: "k", JwtDuration: time.Hour, ServiceAccountAudience: "authn",
		SelfUsername: "authn", SnowplowURL: "http://127.0.0.1:1", Healthy: &healthy, Version: "test",
		ServiceName: "authn", AudienceExchange: cfg,
	})
	require.NoError(t, err)
	return all
}

// POST /exchange is served only with a non-empty allow-list, on the public
// listener only; with none it is not registered (404).
func TestAudienceExchangeSurface(t *testing.T) {
	for name, cfg := range map[string]*exchange.Config{"nil": nil, "empty": {}} {
		all := exchangeRoutes(t, cfg)
		for _, r := range all {
			assert.NotEqual(t, exchange.Path, r.Pattern(), "%s allow-list: not registered", name)
		}
		req := httptest.NewRequest(http.MethodPost, exchange.Path, strings.NewReader("audience=a"))
		req.Header.Set("Authorization", "Bearer x")
		rec := httptest.NewRecorder()
		routes.Serve(all, testLogger()).ServeHTTP(rec, req)
		assert.Equal(t, http.StatusNotFound, rec.Code, "%s allow-list", name)
	}

	all := exchangeRoutes(t, &exchange.Config{Audiences: []exchange.Audience{{Audience: "krateo-replay", TTL: time.Minute, StepUpMaxAge: time.Minute}}})
	var got []string
	for _, r := range all {
		got = append(got, r.Method()+" "+r.Pattern())
	}
	sort.Strings(got)
	want := append(append([]string{}, publicSurface...), "POST /exchange")
	sort.Strings(want)
	assert.Equal(t, want, got)

	found, n := probe(routes.Serve(all, testLogger()))
	assert.Empty(t, found)
	t.Logf("%d unauthenticated requests checked", n)

	// A request with no token is refused 401, not served.
	rec := httptest.NewRecorder()
	routes.Serve(all, testLogger()).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, exchange.Path, strings.NewReader("audience=krateo-replay")))
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// Not on the internal listener.
	for _, r := range buildInternalRoutes(routeOptions{RestConfig: &rest.Config{}, AudienceExchange: &exchange.Config{}}) {
		assert.NotEqual(t, exchange.Path, r.Pattern())
	}
}
