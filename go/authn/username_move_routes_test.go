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

	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/usernames"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

func moveRoutes(t *testing.T, cfg *UsernameMoveConfig) ([]routes.Route, error) {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	healthy := int32(1)
	return buildRoutes(routeOptions{
		RestConfig: &rest.Config{Host: fakeAPIServer(t).URL}, Generator: &mintCounter{},
		PrivateKey: key, KeyID: "k", JwtDuration: time.Hour, ServiceAccountAudience: "authn",
		SelfUsername: "authn", SnowplowURL: "http://127.0.0.1:1", Healthy: &healthy, Version: "test",
		ServiceName: "authn", UsernameMove: cfg,
	})
}

// POST /usernames/move is served only when it is switched on, on the public
// listener only, and to nobody without a token.
func TestUsernameMoveSurface(t *testing.T) {
	all, err := moveRoutes(t, nil)
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	routes.Serve(all, testLogger()).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, usernames.MovePath, strings.NewReader("{}")))
	assert.Equal(t, http.StatusNotFound, rec.Code, "off")

	all, err = moveRoutes(t, &UsernameMoveConfig{Record: func(*http.Request, auditlog.MoveRecord) {}})
	require.NoError(t, err)
	var got []string
	for _, r := range all {
		got = append(got, r.Method()+" "+r.Pattern())
	}
	sort.Strings(got)
	want := append(append([]string{}, publicSurface...), "POST /usernames/move")
	sort.Strings(want)
	assert.Equal(t, want, got)

	found, n := probe(routes.Serve(all, testLogger()))
	assert.Empty(t, found)
	t.Logf("%d unauthenticated requests checked", n)
	rec = httptest.NewRecorder()
	routes.Serve(all, testLogger()).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, usernames.MovePath, strings.NewReader("{}")))
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	for _, r := range buildInternalRoutes(routeOptions{RestConfig: &rest.Config{}}) {
		assert.NotEqual(t, usernames.MovePath, r.Pattern(), "not on the internal listener")
	}
}

// Switched on without an audit record for it, authn doesn't start. When the audit
// library has the action, this test says the opposite.
func TestUsernameMoveDoesNotStartWithoutItsAuditRecord(t *testing.T) {
	require.Error(t, auditlog.UsernameMoveReady())
	_, err := moveRoutes(t, &UsernameMoveConfig{})
	assert.EqualError(t, err, auditlog.UsernameMoveReady().Error())
}
