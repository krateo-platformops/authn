package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/telemetry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/baggage"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// recordSpans turns tracing on, with W3C propagation as telemetry.Setup sets
// it. Call it before the handlers are built.
func recordSpans(t *testing.T) *tracetest.SpanRecorder {
	t.Helper()
	t.Setenv(telemetry.EnvTracingEnabled, "true")
	t.Setenv(telemetry.EnvMetricsEnabled, "false")
	spans := tracetest.NewSpanRecorder()
	provider, propagator := otel.GetTracerProvider(), otel.GetTextMapPropagator()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)))
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	t.Cleanup(func() {
		otel.SetTracerProvider(provider)
		otel.SetTextMapPropagator(propagator)
	})
	return spans
}

func assertNoAddress(t *testing.T, span sdktrace.ReadOnlySpan, addresses ...string) {
	t.Helper()
	kvs := span.Attributes()
	for _, e := range span.Events() {
		kvs = append(kvs, e.Attributes...)
	}
	for _, address := range addresses {
		assert.NotContains(t, span.Name(), address)
		for _, kv := range kvs {
			assert.NotContains(t, kv.Value.Emit(), address, "span attribute %s", kv.Key)
		}
	}
}

// A server span doesn't carry what X-Forwarded-For says, and the handler gets
// the request as it was sent.
//
// okf-feature: metrics-and-traces
func TestServerSpanHasNoForwardedAddress(t *testing.T) {
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	for name, forwarded := range map[string][]string{
		"one value":      {"203.0.113.7"},
		"a list":         {"203.0.113.7, 198.51.100.9"},
		"several values": {"203.0.113.7, 198.51.100.9", "198.51.100.77"},
		"none":           nil,
	} {
		t.Run(name, func(t *testing.T) {
			spans := recordSpans(t)

			req := httptest.NewRequest(http.MethodGet, "/strategies", nil)
			req.Header.Set("Traceparent", "00-"+traceID+"-00f067aa0ba902b7-01")
			req.Header.Set("Baggage", "session_id=abc")
			if forwarded != nil {
				req.Header["X-Forwarded-For"] = append([]string(nil), forwarded...)
			}
			sent, original := req.Header.Clone(), req.Header

			served := false
			h := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				served = true
				assert.Equal(t, sent, r.Header, "the handler's header")
				assert.Equal(t, sent, original, "the request's own map, while it is served")
				assert.Equal(t, traceID, trace.SpanContextFromContext(r.Context()).TraceID().String())
				assert.Equal(t, "abc", baggage.FromContext(r.Context()).Member("session_id").Value())
			})
			public, _, _ := wrapListeners(h, h, h, false)
			public.ServeHTTP(httptest.NewRecorder(), req)

			require.True(t, served)
			assert.Equal(t, sent, original, "the request's own map, afterwards")
			require.Len(t, spans.Ended(), 1)
			span := spans.Ended()[0]
			assert.Equal(t, traceID, span.SpanContext().TraceID().String())
			assertNoAddress(t, span, "203.0.113.7", "198.51.100.9", "198.51.100.77")
		})
	}
}

// The audit record's source_ips is what it is without tracing: the forwarded
// entries, then the peer.
func TestTracingLeavesSourceIPs(t *testing.T) {
	spans := recordSpans(t)
	rig := newEdgeRig(t, "", false)
	res := login(t, rig.public, http.Header{"X-Forwarded-For": {"203.0.113.7, 198.51.100.9", "198.51.100.77"}})
	require.Equal(t, http.StatusOK, res.StatusCode)

	var got []string
	for _, kv := range audittest.Attributes(recordOf(t, rig.rec, "authn.login.basic")) {
		if string(kv.Key) == "krateo.request.source_ips" {
			got = kv.Value.AsStringSlice()
		}
	}
	assert.Equal(t, []string{"203.0.113.7", "198.51.100.9", "198.51.100.77", "127.0.0.1"}, got)

	// The span ends after the handler returns, which may be after the response.
	require.Eventually(t, func() bool { return len(spans.Ended()) == 1 }, time.Second, 10*time.Millisecond)
	assertNoAddress(t, spans.Ended()[0], "203.0.113.7", "198.51.100.9", "198.51.100.77")
}
