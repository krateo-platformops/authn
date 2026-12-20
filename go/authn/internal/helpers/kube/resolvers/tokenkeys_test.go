package resolvers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	oidcv1alpha1 "github.com/krateo-platformops/authn/apis/authn/oidc/v1alpha1"
	"github.com/krateo-platformops/authn/apis/core"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An OIDCConfig that maps identities through a RESTAction is flagged, so an
// exchange can refuse it; its keys still resolve, so the exchange knows it
// was the token's provider.
func TestTokenKeysFlagARESTActionMapping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": discoveredIssuer, "jwks_uri": "https://idp.example/certs"})
	}))
	t.Cleanup(srv.Close)
	cfg := &oidcv1alpha1.OIDCConfig{}
	cfg.Spec.DiscoveryURL = srv.URL

	got, err := tokenKeys(context.Background(), cfg, fetchDiscovery)
	require.NoError(t, err)
	assert.False(t, got.MapsThroughRESTAction)

	cfg.Spec.RESTActionRef = &core.ObjectRef{Name: "userinfo", Namespace: "krateo-system"}
	got, err = tokenKeys(context.Background(), cfg, fetchDiscovery)
	require.NoError(t, err)
	assert.True(t, got.MapsThroughRESTAction)
	assert.Equal(t, discoveredIssuer, got.Issuer)
}

// The discovery document is fetched once per DiscoveryTTL, and a failure once
// per DiscoveryFailureTTL.
func TestTokenKeysResolverCachesDiscovery(t *testing.T) {
	var fetches atomic.Int32
	var down atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		if down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": discoveredIssuer, "jwks_uri": "https://idp.example/certs"})
	}))
	t.Cleanup(srv.Close)

	clock := time.Now()
	r := NewTokenKeysResolver(nil)
	r.now = func() time.Time { return clock }
	ctx := context.Background()

	for range 3 {
		doc, err := r.discovery(ctx, srv.URL)
		require.NoError(t, err)
		assert.Equal(t, "https://idp.example/certs", doc.JWKSURI)
	}
	assert.EqualValues(t, 1, fetches.Load(), "a fresh document is served from the cache")

	down.Store(true)
	clock = clock.Add(DiscoveryTTL - time.Second)
	_, err := r.discovery(ctx, srv.URL)
	require.NoError(t, err, "still fresh")
	assert.EqualValues(t, 1, fetches.Load())

	clock = clock.Add(2 * time.Second)
	for range 3 {
		_, err = r.discovery(ctx, srv.URL)
		assert.ErrorIs(t, err, ErrDiscoveryFailed)
	}
	assert.EqualValues(t, 2, fetches.Load(), "a failure is remembered too")

	down.Store(false)
	clock = clock.Add(DiscoveryFailureTTL + time.Second)
	_, err = r.discovery(ctx, srv.URL)
	require.NoError(t, err, "the provider is back once the failure lapses")
	assert.EqualValues(t, 3, fetches.Load())
}

// Concurrent exchanges share one fetch; one that gives up stops waiting
// without abandoning the fetch, whose outcome is cached for the rest.
func TestTokenKeysResolverSharesOneFetch(t *testing.T) {
	var fetches atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		<-release
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": discoveredIssuer, "jwks_uri": "https://idp.example/certs"})
	}))
	t.Cleanup(srv.Close)
	r := NewTokenKeysResolver(nil)

	gaveUp, cancel := context.WithCancel(context.Background())
	early := make(chan error, 1)
	go func() {
		_, err := r.discovery(gaveUp, srv.URL)
		early <- err
	}()
	require.Eventually(t, func() bool { return fetches.Load() == 1 }, 5*time.Second, 5*time.Millisecond)

	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := r.discovery(context.Background(), srv.URL)
			errs <- err
		}()
	}
	cancel()
	assert.ErrorIs(t, <-early, ErrDiscoveryFailed, "the caller that gave up stops waiting")
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		assert.NoError(t, err)
	}
	_, err := r.discovery(context.Background(), srv.URL)
	require.NoError(t, err)
	assert.EqualValues(t, 1, fetches.Load(), "one fetch served every caller, and is cached")
}

// A provider that accepts the connection and stalls is cut off by
// discoveryTimeout, whatever the caller allows, and remembered as a failure.
func TestDiscoveryTimesOut(t *testing.T) {
	old := discoveryTimeout
	discoveryTimeout = 100 * time.Millisecond
	t.Cleanup(func() { discoveryTimeout = old })

	var fetches atomic.Int32
	stalled := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		fetches.Add(1)
		select {
		case <-stalled:
		case <-req.Context().Done():
		}
	}))
	t.Cleanup(func() { close(stalled); srv.Close() })

	r := NewTokenKeysResolver(nil)
	start := time.Now()
	_, err := r.discovery(context.Background(), srv.URL)
	assert.ErrorIs(t, err, ErrDiscoveryFailed)
	assert.Less(t, time.Since(start), 5*time.Second)
	_, err = r.discovery(context.Background(), srv.URL)
	assert.ErrorIs(t, err, ErrDiscoveryFailed)
	assert.EqualValues(t, 1, fetches.Load(), "the timeout is cached as the provider's failure")
}

// An unanswered discovery fetch is the provider's outage; an answer that
// isn't a document is a misconfiguration. A resolver's cached failure says
// when it will fetch again.
func TestDiscoveryFailuresAreClassified(t *testing.T) {
	answering := func(code int) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example/doc", http.StatusFound)
	}))
	t.Cleanup(redirecting.Close)

	cases := []struct {
		name   string
		url    string
		outage bool
	}{
		{name: "connection refused", outage: true}, // url: gone's, set below
		{name: "503", url: answering(http.StatusServiceUnavailable), outage: true},
		{name: "429", url: answering(http.StatusTooManyRequests), outage: true},
		{name: "404", url: answering(http.StatusNotFound)},
		{name: "a redirect", url: redirecting.URL},
	}
	// gone is closed last, after every other server of the test exists: a closed
	// server's port is free, and one created later could be handed the same port,
	// so the "refused" URL would reach it.
	cases[0].url = gone.URL
	gone.Close()

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := fetchDiscovery(context.Background(), tc.url)
			require.ErrorIs(t, err, ErrDiscoveryFailed)
			assert.Equal(t, tc.outage, errors.Is(err, ErrProviderUnavailable))
		})
	}

	clock := time.Now()
	r := NewTokenKeysResolver(nil)
	r.now = func() time.Time { return clock }
	_, err := r.discovery(context.Background(), gone.URL)
	at, ok := RetryAt(err)
	require.True(t, ok)
	assert.Equal(t, clock.Add(DiscoveryFailureTTL), at)
	assert.ErrorIs(t, err, ErrProviderUnavailable)
	clock = clock.Add(10 * time.Second)
	_, err = r.discovery(context.Background(), gone.URL)
	at, _ = RetryAt(err)
	assert.Equal(t, clock.Add(DiscoveryFailureTTL-10*time.Second), at, "the cached failure keeps its time")
	_, ok = RetryAt(errors.New("plain"))
	assert.False(t, ok)
}

// A discovery document past the cap isn't read into memory.
func TestDiscoveryBodyIsCapped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"issuer":"` + discoveredIssuer + `","pad":"` + strings.Repeat("x", maxDiscoveryBody) + `"}`))
	}))
	t.Cleanup(srv.Close)
	_, err := fetchDiscovery(context.Background(), srv.URL)
	assert.ErrorIs(t, err, ErrDiscoveryFailed)
	assert.Contains(t, err.Error(), "more than")

	exact := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body := `{"issuer":"` + discoveredIssuer + `","pad":"`
		_, _ = w.Write([]byte(body + strings.Repeat("x", maxDiscoveryBody-len(body)-2) + `"}`))
	}))
	t.Cleanup(exact.Close)
	doc, err := fetchDiscovery(context.Background(), exact.URL)
	require.NoError(t, err, "a document of exactly the cap is read")
	assert.Equal(t, discoveredIssuer, doc.Issuer)
}
