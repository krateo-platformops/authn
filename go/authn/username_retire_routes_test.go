package main

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/sessions"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// POST /usernames/retire is served on the internal listener only, and not at all
// while the audit library has no action for it. When it has, internalSurface and
// internalTLSSurface get the route and this test says the opposite.
func TestUsernameRetireSurface(t *testing.T) {
	require.Error(t, auditlog.UsernameRetireReady())
	o := testRouteOptions(t)
	ask := func(rs []routes.Route) int {
		rec := httptest.NewRecorder()
		routes.Serve(rs, testLogger()).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, sessions.RetirePath, strings.NewReader(`{"username":"alice"}`)))
		return rec.Code
	}
	assert.Equal(t, http.StatusNotFound, ask(buildInternalRoutes(o)))

	o.RetireRecord = func(*http.Request, auditlog.RetireRecord) {}
	all := buildInternalRoutes(o)
	var got []string
	for _, r := range all {
		got = append(got, r.Method()+" "+r.Pattern())
	}
	sort.Strings(got)
	want := append(append([]string{}, internalSurface...), "POST /usernames/retire")
	sort.Strings(want)
	assert.Equal(t, want, got)
	assert.Equal(t, http.StatusUnauthorized, ask(all), "to nobody without a token")

	public, err := buildRoutes(o)
	require.NoError(t, err)
	assert.Equal(t, http.StatusNotFound, ask(public))
}

// How long what was issued to a person can live: the longest of every kind of
// token there is, the OIDCConfigs' step-ups included.
func TestLongestLifetime(t *testing.T) {
	status, items := http.StatusOK, ``
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfigList","items":[` + items + `]}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("POD_NAMESPACE", "krateo-system")
	o := routeOptions{RestConfig: &rest.Config{Host: srv.URL}, JwtDuration: 24 * time.Hour}
	longest := func() time.Duration {
		t.Helper()
		d, err := o.longestLifetime(t.Context())
		require.NoError(t, err)
		return d
	}
	assert.Equal(t, 24*time.Hour, longest())
	o.JwtDuration = time.Minute
	assert.Equal(t, 15*time.Minute, longest(), "another kind of token lives longer")
	o.PAM = &PAMConfig{TokenTTL: 2 * time.Hour}
	assert.Equal(t, 2*time.Hour, longest())
	items = `{"metadata":{"name":"a"},"spec":{}},{"metadata":{"name":"b"},"spec":{"stepUp":{"ttl":"30h"}}}`
	assert.Equal(t, 30*time.Hour, longest())

	status = http.StatusInternalServerError
	_, err := o.longestLifetime(t.Context())
	require.Error(t, err, "nobody can tell")
	status, o.JwtDuration = http.StatusOK, 0
	_, err = o.longestLifetime(t.Context())
	require.Error(t, err)
}
