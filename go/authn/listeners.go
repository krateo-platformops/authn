package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/krateo-platformops/authn/internal/answerby"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/middlewares/cors"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/auth/strategies"
	"github.com/krateo-platformops/authn/internal/routes/health"
	"github.com/krateo-platformops/authn/internal/telemetry"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// newListeners builds authn's three servers, as main runs them: the routes
// (listenerHandlers), their instrumentation and the public and edge ones' CORS
// (wrapListeners), each on its own port (newServers). main calls only this, so
// TestNewListeners pins the whole composition. edgeHeader is the header the
// edge listener reads the client's address from; empty (the default) reads none.
func newListeners(o routeOptions, log zerolog.Logger, corsOn bool, origins []string, publicPort, internalPort, edgePort int, edgeHeader string, internalTLS *tls.Config) (public, internal, edge *http.Server, err error) {
	o.InternalTLS = internalTLS != nil
	pub, in, ed, err := listenerHandlers(o, log, edgeHeader)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("building routes: %w", err)
	}
	pub, in, ed = wrapListeners(pub, in, ed, corsOn, origins...)
	return newServers(pub, in, ed, publicPort, internalPort, edgePort, internalTLS)
}

// listenerHandlers builds the three listeners' handlers. The public one serves
// buildRoutes; the edge one serves exactly the same routes (it is the public
// surface behind a trusted proxy, authn#252) and additionally reads the
// client's address from edgeHeader; the internal one serves only what
// in-cluster services call (buildInternalRoutes), and the public one never
// serves its paths: whether a username is held is decided in-cluster, never on
// a public surface. TestListenersServeTheirOwnSurface pins all three.
func listenerHandlers(o routeOptions, log zerolog.Logger, edgeHeader string) (public, internal, edge http.Handler, err error) {
	all, err := buildRoutes(o)
	if err != nil {
		return nil, nil, nil, err
	}
	public = auditlog.Middleware(routes.Serve(all, log))
	// The edge listener's own chain over the same routes. Only here is the
	// header read: a request that did not arrive on the edge port never has it.
	edge = auditlog.EdgeClientAddress(edgeHeader, log, auditlog.Middleware(routes.Serve(all, log)))
	return public, auditlog.Middleware(routes.Serve(buildInternalRoutes(o), log)), edge, nil
}

// The servers' write timeouts: an answer written later is never received. Each
// request carries its server's (answerby), which bounds an issuance's wait, and
// whether the public surface or the internal listener took it.
const (
	publicWriteTimeout   = 50 * time.Second
	internalWriteTimeout = 20 * time.Second
)

// newServers builds the public server on publicPort, the internal one on
// internalPort and the edge one on edgePort, each with its own handler. No two
// may share a port: the internal listener has its own Service, which no public
// route references, and the edge one's NetworkPolicy is per port.
// internalTLS, when not nil, is the internal listener's TLS (authn#145);
// listenAndServe then serves it over TLS only.
func newServers(public, internal, edge http.Handler, publicPort, internalPort, edgePort int, internalTLS *tls.Config) (*http.Server, *http.Server, *http.Server, error) {
	switch {
	case publicPort == internalPort:
		return nil, nil, nil, fmt.Errorf("the internal listener must not share the public port %d", publicPort)
	case edgePort == publicPort:
		return nil, nil, nil, fmt.Errorf("the edge listener must not share the public port %d", publicPort)
	case edgePort == internalPort:
		return nil, nil, nil, fmt.Errorf("the edge listener must not share the internal port %d", internalPort)
	}
	publicServer := func(addr int, h http.Handler) *http.Server {
		return &http.Server{
			Addr:         fmt.Sprintf(":%d", addr),
			Handler:      answerby.Handler(h, publicWriteTimeout, answerby.Public),
			ReadTimeout:  10 * time.Second,
			WriteTimeout: publicWriteTimeout,
			IdleTimeout:  30 * time.Second,
		}
	}
	return publicServer(publicPort, public), &http.Server{
		Addr:         fmt.Sprintf(":%d", internalPort),
		Handler:      answerby.Handler(internal, internalWriteTimeout, answerby.Internal),
		TLSConfig:    internalTLS,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: internalWriteTimeout,
		IdleTimeout:  30 * time.Second,
	}, publicServer(edgePort, edge), nil
}

// publicTLSServers are the public surface's encrypted ports: the public server
// again on tlsPort and the edge one again on edgeTLSPort, over TLS only. Each
// has the very handler of its plain twin, so the two can never serve different
// routes, and what holds for the edge port (it alone reads the client's
// address) holds for its twin. They are extra ports, not a switch: the plain
// ones stay, and callers move one at a time. With a nil cfg there are none.
//
// taken are the ports already in use, the internal listener's among them.
func publicTLSServers(public, edge *http.Server, tlsPort, edgeTLSPort int, cfg *tls.Config, taken ...int) ([]*http.Server, error) {
	if cfg == nil {
		return nil, nil
	}
	if tlsPort == edgeTLSPort {
		return nil, fmt.Errorf("the public and the edge listener must not share the TLS port %d", tlsPort)
	}
	for _, p := range []int{tlsPort, edgeTLSPort} {
		if slices.Contains(taken, p) {
			return nil, fmt.Errorf("the TLS port %d is already another listener's port", p)
		}
	}
	twin := func(s *http.Server, port int) *http.Server {
		return &http.Server{
			Addr:         fmt.Sprintf(":%d", port),
			Handler:      s.Handler,
			TLSConfig:    cfg.Clone(),
			ReadTimeout:  s.ReadTimeout,
			WriteTimeout: s.WriteTimeout,
			IdleTimeout:  s.IdleTimeout,
		}
	}
	return []*http.Server{twin(public, tlsPort), twin(edge, edgeTLSPort)}, nil
}

// shutdownServers stops every server at once: each stops accepting and drains
// within ctx, concurrently, so one draining never keeps another accepting. It
// returns every server's error.
func shutdownServers(ctx context.Context, servers ...*http.Server) error {
	errs := make([]error, len(servers))
	var wg sync.WaitGroup
	for i, s := range servers {
		s.SetKeepAlivesEnabled(false)
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.Shutdown(ctx); err != nil {
				errs[i] = fmt.Errorf("%s: %w", s.Addr, err)
			}
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// How a pod stops: it serves for stopAfter more, and all its requests are done
// within stopWithin, both counted from the signal. The flush follows
// (flushTimeout). The chart's terminationGracePeriodSeconds is longer than the
// two together: Kubernetes kills the pod at its end.
const (
	stopAfter  = 5 * time.Second
	stopWithin = 30 * time.Second
)

// stopServers serves for after more and then shuts the servers down, all within
// within. A pod gets the signal to stop at the moment Kubernetes begins to take
// it out of its Services, and requests reach it until every node knows.
func stopServers(after, within time.Duration, servers ...*http.Server) error {
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()
	time.Sleep(after)
	return shutdownServers(ctx, servers...)
}

// flushTimeout bounds the telemetry and audit flush at shutdown, which runs on
// its own context after the servers have drained.
const flushTimeout = 20 * time.Second

// auditFlushTimeout is the audit records' part of flushTimeout. With a collector
// that is away they take all of it, and the metrics still get the rest.
const auditFlushTimeout = 15 * time.Second

// wrapListeners instruments all three handlers (each request is a server span
// and counts in http.server.*, when those pipelines are opted in) and gives the
// public and the edge one CORS when corsOn: the edge listener is the public
// surface behind a proxy, so it behaves as the public one. The internal handler
// never gets CORS: only in-cluster services call it, never a browser. origins
// are the addresses whose pages may read the answers (parseOrigins); none: any.
// TestWrapListeners pins it. Every answer carries noSniff's header.
//
// otelhttp is outside of everything that serves the request, so the Server span is active when an audit record
// marks it (auditlog.Middleware is inside, from listenerHandlers).
func wrapListeners(public, internal, edge http.Handler, corsOn bool, origins ...string) (http.Handler, http.Handler, http.Handler) {
	public, internal, edge = instrument(public), instrument(internal), instrument(edge)
	if corsOn {
		if len(origins) == 0 {
			origins = []string{"*"}
		}
		withCORS := func(h http.Handler) http.Handler {
			return cors.New(cors.Options{
				AllowedOrigins: origins,
				AllowedMethods: []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
				// traceparent/tracestate/baggage are REQUIRED so the cross-origin
				// browser->authn hop can carry W3C trace context to authn.
				AllowedHeaders: []string{"Accept", "Authorization", "Content-Type", "X-Auth-Code", "X-Code-Verifier", "traceparent", "tracestate", "baggage"},
				ExposedHeaders: []string{"Link", "Retry-After", strategies.HeaderIncomplete},
				// No AllowCredentials: authn reads no cookie.
				MaxAge: 300, // Maximum value not ignored by any of major browsers
			}).Handler(h)
		}
		public, edge = withCORS(public), withCORS(edge)
	}
	return noSniff(public), noSniff(internal), noSniff(edge)
}

// noSniff tells browsers to take every answer for the type it says it is, an
// error and a preflight's answer too. It is outermost, so no answer a handler
// gives passes it by.
func noSniff(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		h.ServeHTTP(w, r)
	})
}

// instrument is OpenTelemetry's HTTP server instrumentation (gated, default
// OFF). When metrics are opted in, it emits http.server.* instruments; when
// tracing is opted in, it wraps with otelhttp so each inbound request becomes a
// server span (named by its route, telemetry.MatchedRoute) and traceparent is extracted. The span
// doesn't see X-Forwarded-For (telemetry.HideForwardedFor). /health is
// filtered out of tracing to avoid probe noise. When both are off, h is
// returned untouched.
func instrument(h http.Handler) http.Handler {
	if telemetry.MetricsEnabled() || telemetry.TracingEnabled() {
		h = telemetry.Answered(h)
	}
	if telemetry.MetricsEnabled() {
		h = telemetry.MetricsMiddleware(h)
	}
	if telemetry.TracingEnabled() {
		h = telemetry.HideForwardedFor(h, func(h http.Handler) http.Handler {
			return otelhttp.NewHandler(h, serviceName,
				otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string {
					return telemetry.Method(r.Method)
				}),
				otelhttp.WithFilter(func(r *http.Request) bool {
					return r.URL.Path != health.Path
				}),
			)
		})
	}
	return h
}
