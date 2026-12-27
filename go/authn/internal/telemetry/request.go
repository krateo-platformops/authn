package telemetry

import (
	"context"
	"errors"
	"net/http"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// What the request metrics (MetricsMiddleware) and the server span (otelhttp)
// say alike about a request: its route, its method, and its status when the
// caller has gone.

type routeKey struct{}

// MatchedRoute tells ctx's request's metrics and server span which route its
// path is, by the route's own pattern: the span has it as http.route and as its
// name. Without metrics and tracing it does nothing.
func MatchedRoute(ctx context.Context, pattern string) {
	if route, ok := ctx.Value(routeKey{}).(*string); ok {
		*route = pattern
	}
	span := trace.SpanFromContext(ctx)
	span.SetName(pattern)
	span.SetAttributes(attribute.String("http.route", pattern))
}

// Method is m when HTTP defines it, and _OTHER otherwise. It is also the name
// of a server span without a route.
func Method(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return m
	}
	return "_OTHER"
}

// StatusClientClosedRequest is the status of a request whose caller closed the
// connection before a 5xx answer. Nobody receives it: it is for the metrics and
// the server span, in which it is no error.
const StatusClientClosedRequest = 499

// Answered serves h with a 5xx answer turned into StatusClientClosedRequest
// when the caller has closed the connection by then. It goes inside whatever
// reads the status.
func Answered(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(&answered{ResponseWriter: w, ctx: r.Context()}, r)
	})
}

type answered struct {
	http.ResponseWriter
	ctx context.Context
}

func (a *answered) WriteHeader(code int) {
	if code >= http.StatusInternalServerError && errors.Is(a.ctx.Err(), context.Canceled) {
		code = StatusClientClosedRequest
	}
	a.ResponseWriter.WriteHeader(code)
}

// Unwrap is for http.ResponseController.
func (a *answered) Unwrap() http.ResponseWriter { return a.ResponseWriter }
