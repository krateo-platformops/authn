package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/answerby"
	"github.com/krateo-platformops/authn/internal/telemetry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"k8s.io/client-go/rest"
)

func testRouteOptions(t *testing.T) routeOptions {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	healthy := int32(1)
	return routeOptions{
		RestConfig:             &rest.Config{Host: fakeAPIServer(t).URL},
		Generator:              &mintCounter{},
		PrivateKey:             key,
		KeyID:                  "k",
		JwtDuration:            time.Hour,
		ServiceAccountAudience: "authn",
		SelfUsername:           "authn",
		SnowplowURL:            "http://127.0.0.1:1",
		Healthy:                &healthy,
		Version:                "test",
		ServiceName:            "authn",
	}
}

func serve(h http.Handler, method, path string) int {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(`{"username":"alice"}`)))
	return rec.Code
}

// The two listeners serve their own surfaces, as main builds them: the public
// one never answers /usernames/check, and the internal one serves it and
// nothing public.
func TestListenersServeTheirOwnSurface(t *testing.T) {
	public, internal, edge, err := listenerHandlers(testRouteOptions(t), testLogger(), "")
	require.NoError(t, err)

	assert.Equal(t, http.StatusNotFound, serve(public, http.MethodPost, "/usernames/check"),
		"the public listener must not serve /usernames/check")
	assert.Equal(t, http.StatusOK, serve(public, http.MethodGet, "/health"))

	assert.Equal(t, http.StatusUnauthorized, serve(internal, http.MethodPost, "/usernames/check"),
		"the internal listener serves the check (refusing a caller with no bearer)")
	for _, path := range []string{"/health", "/strategies", "/.well-known/jwks.json"} {
		assert.Equal(t, http.StatusNotFound, serve(internal, http.MethodGet, path), "the internal listener serves %s", path)
	}

	// The edge listener is the public surface: the same routes, none of the
	// internal one's.
	assert.Equal(t, http.StatusNotFound, serve(edge, http.MethodPost, "/usernames/check"),
		"the edge listener must not serve /usernames/check")
	assert.Equal(t, http.StatusOK, serve(edge, http.MethodGet, "/health"))
	assert.Equal(t, http.StatusOK, serve(edge, http.MethodGet, "/strategies"))
}

// The edge listener serves exactly the public routes, with the same answers,
// and leaks nothing the public surface does not (TestPublicSurface's probe).
func TestEdgeSurfaceIsThePublicSurface(t *testing.T) {
	ro := testRouteOptions(t)
	all, err := buildRoutes(ro)
	require.NoError(t, err)
	var want []string
	for _, r := range all {
		want = append(want, r.Method()+" "+r.Pattern())
	}
	sort.Strings(want)
	require.Equal(t, publicSurface, want)

	public, internal, edge, err := listenerHandlers(ro, testLogger(), "X-Krateo-Client-Address")
	require.NoError(t, err)
	for _, route := range publicSurface {
		method, path, _ := strings.Cut(route, " ")
		assert.Equal(t, serve(public, method, path), serve(edge, method, path), "%s answers the same on the edge", route)
	}
	for _, route := range []string{"POST /usernames/check", "POST /delegate/token"} {
		method, path, _ := strings.Cut(route, " ")
		assert.Equal(t, http.StatusNotFound, serve(edge, method, path), "the edge serves %s", route)
		_ = internal
	}
	found, n := probe(edge)
	assert.Empty(t, found, "a request without a successful login got something it must not, on the edge")
	t.Logf("%d unauthenticated requests checked on the edge", n)
}

// Each server gets its own handler and port, and the two may not share one.
func TestNewServers(t *testing.T) {
	public, internal, edge, err := listenerHandlers(testRouteOptions(t), testLogger(), "")
	require.NoError(t, err)

	_, _, _, err = newServers(public, internal, edge, 8082, 8082, 8092, nil)
	assert.Error(t, err, "internal on the public port")
	_, _, _, err = newServers(public, internal, edge, 8082, 8090, 8082, nil)
	assert.Error(t, err, "edge on the public port")
	_, _, _, err = newServers(public, internal, edge, 8082, 8090, 8090, nil)
	assert.Error(t, err, "edge on the internal port")

	pub, in, ed, err := newServers(public, internal, edge, 8082, 8090, 8092, nil)
	require.NoError(t, err)
	assert.Equal(t, ":8082", pub.Addr)
	assert.Equal(t, ":8090", in.Addr)
	assert.Equal(t, ":8092", ed.Addr)
	assert.Equal(t, http.StatusNotFound, serve(ed.Handler, http.MethodPost, "/usernames/check"),
		"the edge server's handler is the public surface")
	assert.Equal(t, http.StatusNotFound, serve(pub.Handler, http.MethodPost, "/usernames/check"),
		"the public server's handler is the public one")
	assert.Equal(t, http.StatusUnauthorized, serve(in.Handler, http.MethodPost, "/usernames/check"),
		"the internal server's handler is the internal one")
}

// Each server's requests carry that server's own write timeout, so an
// issuance's wait ends while its answer can still be written (authn#287), and
// the listener's name: the edge listener is the public surface (authn#324).
func TestServersCarryTheirWriteTimeout(t *testing.T) {
	var until time.Time
	var listener answerby.Listener
	h := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		until, listener = answerby.WaitUntil(r.Context()), answerby.ListenerOf(r.Context())
	})
	public, internal, edge, err := newServers(h, h, h, 8082, 8090, 8092, nil)
	require.NoError(t, err)
	for name, s := range map[string]*http.Server{"public": public, "internal": internal, "edge": edge} {
		require.Greater(t, s.WriteTimeout, answerby.Reserve+5*time.Second, name)
		s.Handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/", nil))
		assert.WithinDuration(t, time.Now().Add(s.WriteTimeout-answerby.Reserve), until, time.Second, name)
		want := answerby.Public
		if name == "internal" {
			want = answerby.Internal
		}
		assert.Equal(t, want, listener, name)
	}
}

// startServer serves h on a free local port and returns the server and its URL.
func startServer(t *testing.T, h http.Handler) (*http.Server, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	s := &http.Server{Addr: ln.Addr().String(), Handler: h}
	go func() { _ = s.Serve(ln) }()
	return s, "http://" + ln.Addr().String()
}

// refusesConnections reports whether nothing accepts at url's address any more.
func refusesConnections(url string) bool {
	c, err := net.DialTimeout("tcp", strings.TrimPrefix(url, "http://"), 200*time.Millisecond)
	if err != nil {
		return true
	}
	_ = c.Close()
	return false
}

// While one server drains a slow request, the other has already stopped
// accepting; and a server forced past the deadline doesn't keep the others
// open. Both errors are reported.
func TestShutdownServersStopsAllAtOnce(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	slow, slowURL := startServer(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(started)
		<-release
	}))
	other, otherURL := startServer(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer close(release)

	go func() { _, _ = http.Get(slowURL) }()
	<-started

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- shutdownServers(ctx, slow, other) }()

	require.Eventually(t, func() bool { return refusesConnections(otherURL) }, time.Second, 20*time.Millisecond,
		"the second server still accepts while the first drains")

	err := <-done
	require.Error(t, err, "the slow server is forced past the deadline")
	assert.True(t, errors.Is(err, context.DeadlineExceeded))
	assert.Contains(t, err.Error(), slow.Addr)
	assert.NotContains(t, err.Error(), other.Addr, "the server that drained cleanly reports nothing")
	assert.True(t, refusesConnections(otherURL))
}

// preflight is a browser's CORS preflight for path, and the
// Access-Control-Allow-Origin it got back.
func preflight(h http.Handler, path string) string {
	req := httptest.NewRequest(http.MethodOptions, path, nil)
	req.Header.Set("Origin", "https://portal.example.test")
	req.Header.Set("Access-Control-Request-Method", http.MethodPost)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Header().Get("Access-Control-Allow-Origin")
}

// main's wrapping: both listeners are instrumented, and only the public one
// answers a browser's CORS preflight; the internal one never does, whatever
// AUTHN_CORS says.
func TestWrapListeners(t *testing.T) {
	t.Setenv(telemetry.EnvTracingEnabled, "true")
	t.Setenv(telemetry.EnvMetricsEnabled, "false")
	spans := tracetest.NewSpanRecorder()
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)))
	t.Cleanup(func() { otel.SetTracerProvider(prev) })

	public, internal, edge, err := listenerHandlers(testRouteOptions(t), testLogger(), "")
	require.NoError(t, err)

	pub, in, ed := wrapListeners(public, internal, edge, true)
	assert.NotEmpty(t, preflight(ed, "/strategies"), "the edge listener answers a CORS preflight as the public one does")
	assert.NotEmpty(t, preflight(pub, "/strategies"), "the public listener answers a CORS preflight when CORS is on")
	assert.Empty(t, preflight(in, "/usernames/check"), "the internal listener must never answer a CORS preflight")

	serve(pub, http.MethodGet, "/strategies")
	serve(in, http.MethodPost, "/usernames/check")
	var names []string
	for _, s := range spans.Ended() {
		names = append(names, s.Name())
	}
	assert.Contains(t, names, "/strategies", "the public listener is instrumented")
	assert.Contains(t, names, "/usernames/check", "the internal listener is instrumented")

	pub, _, ed = wrapListeners(public, internal, edge, false)
	assert.Empty(t, preflight(ed, "/strategies"), "CORS off: no preflight answer on the edge either")
	assert.Empty(t, preflight(pub, "/strategies"), "CORS off: no preflight answer")
}

// A page on another origin reads how long to wait: without the exposed header
// the browser hides Retry-After from it.
func TestRetryAfterIsReadableAcrossOrigins(t *testing.T) {
	public, internal, edge, err := listenerHandlers(testRouteOptions(t), testLogger(), "")
	require.NoError(t, err)
	pub, _, ed := wrapListeners(public, internal, edge, true)
	for name, h := range map[string]http.Handler{"public": pub, "edge": ed} {
		req := httptest.NewRequest(http.MethodGet, "/strategies", nil)
		req.Header.Set("Origin", "https://portal.example.com")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		assert.Contains(t, rec.Header().Get("Access-Control-Expose-Headers"), "Retry-After", name)
		assert.Contains(t, rec.Header().Get("Access-Control-Expose-Headers"), "X-Strategies-Incomplete", name)
	}
}

// The servers main runs: each listener on its own port with its own surface,
// both instrumented, and CORS on the public one only.
func TestNewListeners(t *testing.T) {
	t.Setenv(telemetry.EnvTracingEnabled, "true")
	t.Setenv(telemetry.EnvMetricsEnabled, "false")
	spans := tracetest.NewSpanRecorder()
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)))
	t.Cleanup(func() { otel.SetTracerProvider(prev) })

	_, _, _, err := newListeners(testRouteOptions(t), testLogger(), true, nil, 8082, 8082, 8092, "", nil)
	assert.Error(t, err, "both listeners on one port")
	_, _, _, err = newListeners(testRouteOptions(t), testLogger(), true, nil, 8082, 8090, 8090, "", nil)
	assert.Error(t, err, "the edge on the internal port")

	pub, in, ed, err := newListeners(testRouteOptions(t), testLogger(), true, nil, 8082, 8090, 8092, "", nil)
	require.NoError(t, err)
	assert.Equal(t, ":8082", pub.Addr)
	assert.Equal(t, ":8092", ed.Addr)
	assert.True(t, func() bool {
		before := len(spans.Ended())
		assert.Equal(t, http.StatusOK, serve(ed.Handler, http.MethodGet, "/strategies"))
		return len(spans.Ended()) > before
	}(), "the edge server is instrumented")
	assert.NotEmpty(t, preflight(ed.Handler, "/strategies"), "the edge server answers a CORS preflight")
	assert.Equal(t, ":8090", in.Addr)

	// spanned serves one request and reports whether it ended a server span.
	spanned := func(h http.Handler, method, path string, want int) bool {
		before := len(spans.Ended())
		assert.Equal(t, want, serve(h, method, path), "%s %s", method, path)
		return len(spans.Ended()) > before
	}
	assert.True(t, spanned(pub.Handler, http.MethodGet, "/strategies", http.StatusOK), "the public server is instrumented")
	assert.True(t, spanned(in.Handler, http.MethodPost, "/usernames/check", http.StatusUnauthorized), "the internal server is instrumented")
	assert.Equal(t, http.StatusNotFound, serve(pub.Handler, http.MethodPost, "/usernames/check"))
	assert.Equal(t, http.StatusNotFound, serve(in.Handler, http.MethodGet, "/strategies"))

	assert.NotEmpty(t, preflight(pub.Handler, "/strategies"), "the public server answers a CORS preflight")
	assert.Empty(t, preflight(in.Handler, "/usernames/check"), "the internal server never answers a CORS preflight")

	// The client assertion's exchange is served with TLS only, and never publicly.
	assert.Equal(t, http.StatusNotFound, serve(in.Handler, http.MethodPost, "/delegate/token"), "without TLS")
	pub, in, _, err = newListeners(testRouteOptions(t), testLogger(), true, nil, 8082, 8090, 8092, "", &tls.Config{MinVersion: tls.VersionTLS12})
	require.NoError(t, err)
	assert.Equal(t, http.StatusBadRequest, serve(in.Handler, http.MethodPost, "/delegate/token"), "with TLS: an empty form")
	assert.Equal(t, http.StatusNotFound, serve(pub.Handler, http.MethodPost, "/delegate/token"), "publicly")

}

// A pod that is told to stop answers new connections for a while, and only then
// refuses them.
func TestStopServersServesForAWhile(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http.Server{Addr: lis.Addr().String(), Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})}
	go func() { _ = srv.Serve(lis) }()

	get := func() error {
		cli := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 5 * time.Second}
		res, err := cli.Get("http://" + srv.Addr)
		if err == nil {
			_ = res.Body.Close()
		}
		return err
	}
	const after = time.Second
	begin, done := time.Now(), make(chan error, 1)
	go func() { done <- stopServers(after, 10*time.Second, srv) }()
	served := 0
	for time.Since(begin) < after/2 {
		require.NoError(t, get())
		served++
	}
	assert.Positive(t, served)
	require.NoError(t, <-done)
	assert.GreaterOrEqual(t, time.Since(begin), after)
	assert.Error(t, get(), "stopped")
}
