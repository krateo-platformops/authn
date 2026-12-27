package telemetry

import (
	"context"
	"errors"
	"net/http"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// MetricsMiddleware wraps an http.Handler emitting http.server.* semconv style
// instruments (request count, request duration histogram, error count).
//
// It is GATED: when the metrics pipeline is not opted in (OTEL_METRICS_ENABLED
// false), Setup never registers a real MeterProvider, otel.Meter returns a
// no-op meter, and callers should not wrap the handler at all (see main.go).
// If wrapped anyway with metrics off, the no-op meter makes every record a
// cheap no-op — but the off-path in main.go skips wrapping entirely so the
// handler chain stays byte-identical.
//
// The attributes, by the semantic conventions:
//   - http.route is the pattern the route table reports (MatchedRoute), and is
//     absent for a path that isn't one of authn's;
//   - http.request.method is _OTHER for a method HTTP doesn't define;
//   - a request whose caller closed the connection before a 5xx answer has the
//     status code 499 (StatusClientClosedRequest), and is no error.
func MetricsMiddleware(next http.Handler) http.Handler {
	meter := otel.Meter("github.com/krateo-platformops/authn")

	requestCount, _ := meter.Int64Counter(
		"http.server.request.count",
		metric.WithDescription("Total number of HTTP requests served."),
		metric.WithUnit("{request}"),
	)
	errorCount, _ := meter.Int64Counter(
		"http.server.error.count",
		metric.WithDescription("Total number of HTTP requests that resulted in a 5xx response."),
		metric.WithUnit("{request}"),
	)
	duration, _ := meter.Float64Histogram(
		"http.server.request.duration",
		metric.WithDescription("Duration of inbound HTTP requests."),
		metric.WithUnit("s"),
	)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()

		var route string
		sw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r.WithContext(context.WithValue(r.Context(), routeKey{}, &route)))

		code := sw.status
		if code >= http.StatusInternalServerError && errors.Is(r.Context().Err(), context.Canceled) {
			code = StatusClientClosedRequest
		}
		set := []attribute.KeyValue{
			attribute.String("http.request.method", method(r.Method)),
			attribute.Int("http.response.status_code", code),
		}
		if route != "" {
			set = append(set, attribute.String("http.route", route))
		}
		attrs := metric.WithAttributes(set...)

		requestCount.Add(r.Context(), 1, attrs)
		duration.Record(r.Context(), time.Since(start).Seconds(), attrs)
		if code >= http.StatusInternalServerError {
			errorCount.Add(r.Context(), 1, attrs)
		}
	})
}

// StatusClientClosedRequest is the status code counted for a request whose
// caller closed the connection before authn's 5xx answer. Nobody receives it.
const StatusClientClosedRequest = 499

type routeKey struct{}

// MatchedRoute tells ctx's request's metrics which route its path is, by the
// route's own pattern. Without the metrics it does nothing.
func MatchedRoute(ctx context.Context, pattern string) {
	if route, ok := ctx.Value(routeKey{}).(*string); ok {
		*route = pattern
	}
}

// method is m when HTTP defines it, and _OTHER otherwise.
func method(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return m
	}
	return "_OTHER"
}

// statusRecorder captures the response status code for metric labelling.
type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.wroteHeader {
		s.status = code
		s.wroteHeader = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if !s.wroteHeader {
		s.wroteHeader = true
	}
	return s.ResponseWriter.Write(b)
}
