package main

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"github.com/krateo-platformops/authn/internal/signinlimit"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type heldRoute struct {
	entered chan struct{}
	gate    chan struct{}
}

func (heldRoute) Name() string    { return "held" }
func (heldRoute) Pattern() string { return "/held" }
func (heldRoute) Method() string  { return http.MethodGet }
func (r heldRoute) Handler() http.HandlerFunc {
	return func(http.ResponseWriter, *http.Request) { r.entered <- struct{}{}; <-r.gate }
}

// Which routes the limit holds for, on every listener: with all places taken the
// sign-ins are refused, and nothing else is, above all no sign-out and not the
// health. A new route shows up here: decide which of the two it is.
//
// okf-feature: sign-in-limit
func TestSignInLimitCoversTheSignInsOnly(t *testing.T) {
	people := []string{"GET /basic/login", "GET /oauth/login", "GET /oidc/login", "POST /ldap/login", "POST /oidc/stepup"}
	services := []string{"POST /delegate", "POST /serviceaccount/login", "POST /token"}

	lim, err := signinlimit.New(signinlimit.Limits{People: 1, Services: 1}, zerolog.Nop())
	require.NoError(t, err)
	o := testRouteOptions(t)
	o.SignInLimit = lim
	o.InternalTLS = true
	public, internal, edge, err := listenerHandlers(o, testLogger(), "")
	require.NoError(t, err)

	refused := func(h http.Handler, surface []string) []string {
		var out []string
		for _, r := range surface {
			method, path, _ := strings.Cut(r, " ")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(method, path, nil))
			if rec.Code == http.StatusServiceUnavailable && rec.Header().Get("Retry-After") == "5" {
				if path == "/token" {
					assert.JSONEq(t, `{"error":"temporarily_unavailable","error_description":"too many sign-ins at the moment, try again"}`, rec.Body.String())
				} else {
					assert.Contains(t, rec.Body.String(), `"reason":"SignInLimitReached"`, r)
				}
				out = append(out, r)
			}
		}
		sort.Strings(out)
		return out
	}
	var in []string
	for _, r := range buildInternalRoutes(o) {
		in = append(in, r.Method()+" "+r.Pattern())
	}

	assert.Empty(t, refused(public, publicSurface), "places are free")

	for _, tc := range []struct {
		kind             signinlimit.Kind
		public, internal []string
	}{
		{signinlimit.People, people, nil},
		{signinlimit.Services, services, []string{"POST /delegate/token"}},
	} {
		held := heldRoute{make(chan struct{}), make(chan struct{})}
		done := make(chan struct{})
		go func() {
			defer close(done)
			lim.Route(tc.kind, held, nil).Handler()(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/held", nil))
		}()
		<-held.entered
		assert.Equal(t, tc.public, refused(public, publicSurface), "public, %s", tc.kind)
		assert.Equal(t, tc.public, refused(edge, publicSurface), "edge, %s", tc.kind)
		assert.Equal(t, tc.internal, refused(internal, in), "internal, %s", tc.kind)
		close(held.gate)
		<-done
		assert.Empty(t, refused(public, publicSurface), "the place is free again")
	}
}
