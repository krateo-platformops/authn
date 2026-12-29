package resolvers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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
	"k8s.io/client-go/rest"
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

	discover := func(ctx context.Context, url string) (DiscoveryEndpointResponse, error) {
		return fetchDiscovery(ctx, nil, url)
	}
	got, err := tokenKeys(context.Background(), cfg, discover)
	require.NoError(t, err)
	assert.False(t, got.MapsThroughRESTAction)

	cfg.Spec.RESTActionRef = &core.ObjectRef{Name: "userinfo", Namespace: "krateo-system"}
	got, err = tokenKeys(context.Background(), cfg, discover)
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
		doc, err := r.discovery(ctx, nil, srv.URL)
		require.NoError(t, err)
		assert.Equal(t, "https://idp.example/certs", doc.JWKSURI)
	}
	assert.EqualValues(t, 1, fetches.Load(), "a fresh document is served from the cache")

	down.Store(true)
	clock = clock.Add(DiscoveryTTL - time.Second)
	_, err := r.discovery(ctx, nil, srv.URL)
	require.NoError(t, err, "still fresh")
	assert.EqualValues(t, 1, fetches.Load())

	clock = clock.Add(2 * time.Second)
	for range 3 {
		_, err = r.discovery(ctx, nil, srv.URL)
		assert.ErrorIs(t, err, ErrDiscoveryFailed)
	}
	assert.EqualValues(t, 2, fetches.Load(), "a failure is remembered too")

	down.Store(false)
	clock = clock.Add(DiscoveryFailureTTL + time.Second)
	_, err = r.discovery(ctx, nil, srv.URL)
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
		_, err := r.discovery(gaveUp, nil, srv.URL)
		early <- err
	}()
	require.Eventually(t, func() bool { return fetches.Load() == 1 }, 5*time.Second, 5*time.Millisecond)

	var wg sync.WaitGroup
	errs := make(chan error, 5)
	for range 5 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := r.discovery(context.Background(), nil, srv.URL)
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
	_, err := r.discovery(context.Background(), nil, srv.URL)
	require.NoError(t, err)
	assert.EqualValues(t, 1, fetches.Load(), "one fetch served every caller, and is cached")
}

// A caller that found the document out of date just before another caller's
// fetch ended uses that fetch's document, and doesn't start one of its own.
func TestTokenKeysResolverLooksAgainBeforeFetching(t *testing.T) {
	var fetches atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fetches.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": discoveredIssuer, "jwks_uri": "https://idp.example/certs"})
	}))
	t.Cleanup(srv.Close)
	r := NewTokenKeysResolver(nil)
	ctx := context.Background()
	_, err := r.discovery(ctx, nil, srv.URL)
	require.NoError(t, err)

	// From here the document is out of date, and the first caller to ask the
	// time is held there: it has read the old document and not yet judged it.
	later := time.Now().Add(DiscoveryTTL + time.Second)
	held, release := make(chan struct{}), make(chan struct{})
	var asked atomic.Bool
	r.now = func() time.Time {
		if asked.CompareAndSwap(false, true) {
			close(held)
			<-release
		}
		return later
	}
	slow := make(chan error, 1)
	go func() {
		_, err := r.discovery(ctx, nil, srv.URL)
		slow <- err
	}()
	<-held
	_, err = r.discovery(ctx, nil, srv.URL)
	require.NoError(t, err)
	assert.EqualValues(t, 2, fetches.Load(), "the document was out of date")
	close(release)
	require.NoError(t, <-slow)
	assert.EqualValues(t, 2, fetches.Load(), "the slow caller uses the document just fetched")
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
	_, err := r.discovery(context.Background(), nil, srv.URL)
	assert.ErrorIs(t, err, ErrDiscoveryFailed)
	assert.Less(t, time.Since(start), 5*time.Second)
	_, err = r.discovery(context.Background(), nil, srv.URL)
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
			_, err := fetchDiscovery(context.Background(), nil, tc.url)
			require.ErrorIs(t, err, ErrDiscoveryFailed)
			assert.Equal(t, tc.outage, errors.Is(err, ErrProviderUnavailable))
		})
	}

	clock := time.Now()
	r := NewTokenKeysResolver(nil)
	r.now = func() time.Time { return clock }
	_, err := r.discovery(context.Background(), nil, gone.URL)
	at, ok := RetryAt(err)
	require.True(t, ok)
	assert.Equal(t, clock.Add(DiscoveryFailureTTL), at)
	assert.ErrorIs(t, err, ErrProviderUnavailable)
	clock = clock.Add(10 * time.Second)
	_, err = r.discovery(context.Background(), nil, gone.URL)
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
	_, err := fetchDiscovery(context.Background(), nil, srv.URL)
	assert.ErrorIs(t, err, ErrDiscoveryFailed)
	assert.Contains(t, err.Error(), "more than")

	exact := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body := `{"issuer":"` + discoveredIssuer + `","pad":"`
		_, _ = w.Write([]byte(body + strings.Repeat("x", maxDiscoveryBody-len(body)-2) + `"}`))
	}))
	t.Cleanup(exact.Close)
	doc, err := fetchDiscovery(context.Background(), nil, exact.URL)
	require.NoError(t, err, "a document of exactly the cap is read")
	assert.Equal(t, discoveredIssuer, doc.Issuer)
}

// A document is kept by the client it was read with as well as by its URL: one
// OIDCConfig's CA says nothing about another's.
func TestDiscoveryIsCachedByClient(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": discoveredIssuer})
	}))
	t.Cleanup(srv.Close)
	r := NewDiscoveryCache(nil)

	_, err := r.discovery(context.Background(), srv.Client(), srv.URL)
	require.NoError(t, err)
	_, err = r.discovery(context.Background(), nil, srv.URL)
	require.ErrorIs(t, err, ErrProviderUnavailable, "the system roots don't verify it, whatever another client read")
	_, err = r.discovery(context.Background(), srv.Client(), srv.URL)
	require.NoError(t, err, "nor does that failure count for the one that trusts it")
}

// GET /strategies reads a provider's document with its spec.tlsCA too.
func TestEndpointsOfAProviderWithAPrivateCA(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": discoveredIssuer,
			"authorization_endpoint": "https://idp.example/auth", "token_endpoint": "https://idp.example/token"})
	}))
	t.Cleanup(idp.Close)
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: idp.Certificate().Raw}))
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/api/v1/namespaces/krateo-system/secrets/idp-ca", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"idp-ca","namespace":"krateo-system"},"data":{"ca.crt":"` + ca + `"}}`))
	}))
	t.Cleanup(api.Close)
	cfg := &oidcv1alpha1.OIDCConfig{}
	cfg.Spec.DiscoveryURL = idp.URL
	r := NewDiscoveryCache(&rest.Config{Host: api.URL})

	require.Error(t, r.Endpoints(context.Background(), cfg.DeepCopy()), "without tlsCA")

	cfg.Spec.TLSCA = &core.SecretKeySelector{Name: "idp-ca", Namespace: "krateo-system", Key: "ca.crt"}
	require.NoError(t, r.Endpoints(context.Background(), cfg))
	assert.Equal(t, "https://idp.example/token", cfg.Spec.TokenURL)
}

// For the sign-in page an outage is kept for a shorter time than any other
// failure, and token exchanges keep their own.
func TestSignInPageCacheAsksAgainSoonAfterAnOutage(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		cache  *DiscoveryCache
		kept   time.Duration
	}{
		"the page, an outage":         {http.StatusBadGateway, NewSignInPageCache(nil), SignInPageOutageTTL},
		"the page, a wrong address":   {http.StatusNotFound, NewSignInPageCache(nil), DiscoveryFailureTTL},
		"a token exchange, an outage": {http.StatusBadGateway, NewTokenKeysResolver(nil).DiscoveryCache, DiscoveryFailureTTL},
		"any other cache, an outage":  {http.StatusBadGateway, NewDiscoveryCache(nil), DiscoveryFailureTTL},
	} {
		t.Run(name, func(t *testing.T) {
			var fetches atomic.Int32
			idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fetches.Add(1)
				w.WriteHeader(tc.status)
			}))
			t.Cleanup(idp.Close)
			clock := time.Now()
			tc.cache.now = func() time.Time { return clock }
			ask := func() error {
				_, err := tc.cache.discovery(context.Background(), nil, idp.URL)
				require.Error(t, err)
				return err
			}

			at, ok := RetryAt(ask())
			require.True(t, ok)
			assert.Equal(t, clock.Add(tc.kept), at)
			clock = clock.Add(tc.kept - time.Second)
			ask()
			assert.EqualValues(t, 1, fetches.Load(), "still kept")
			clock = clock.Add(2 * time.Second)
			ask()
			assert.EqualValues(t, 2, fetches.Load(), "asked again")
		})
	}
}

// The sign-in page waits only once for a provider that is away: after that it
// gets the last outcome soon, while the provider is asked in the background. A
// provider that is back is listed at once.
func TestSignInPageDoesNotWaitForAProviderThatIsAway(t *testing.T) {
	var fetches atomic.Int32
	var hang atomic.Bool
	release := make(chan struct{})
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := fetches.Add(1)
		if hang.Load() {
			<-release
		}
		if n == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": discoveredIssuer})
	}))
	t.Cleanup(idp.Close)
	c := NewSignInPageCache(nil)
	assert.Equal(t, SignInPageWait, c.outageWait)
	c.outageWait = 50 * time.Millisecond
	var ahead atomic.Int64
	base := time.Now()
	c.now = func() time.Time { return base.Add(time.Duration(ahead.Load())) }
	ask := func() (DiscoveryEndpointResponse, error) { return c.discovery(context.Background(), nil, idp.URL) }

	_, err := ask()
	require.ErrorIs(t, err, ErrProviderUnavailable)

	// The outcome is no longer kept, and the provider hangs.
	hang.Store(true)
	ahead.Store(int64(SignInPageOutageTTL + time.Second))
	for range 3 {
		start := time.Now()
		_, err = ask()
		require.ErrorIs(t, err, ErrProviderUnavailable)
		assert.Less(t, time.Since(start), 5*time.Second)
		at, ok := RetryAt(err)
		require.True(t, ok)
		assert.Equal(t, c.now().Add(SignInPageOutageTTL), at)
	}
	assert.EqualValues(t, 2, fetches.Load(), "one fetch in the background, shared")

	// It answers after all: the fetch nobody waits for any more fills the cache.
	close(release)
	require.Eventually(t, func() bool { doc, err := ask(); return err == nil && doc.Issuer == discoveredIssuer }, 5*time.Second, 5*time.Millisecond)
	assert.EqualValues(t, 2, fetches.Load())
}

// Only the sign-in page's cache gives up early: a token exchange needs the
// answer itself.
func TestATokenExchangeWaitsForTheProvider(t *testing.T) {
	assert.Zero(t, NewTokenKeysResolver(nil).outageWait)
	assert.Zero(t, NewDiscoveryCache(nil).outageWait)
}
