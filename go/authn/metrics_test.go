package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/telemetry"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// testRoute answers its path and method with h.
type testRoute struct {
	path, method string
	h            http.HandlerFunc
}

func (r testRoute) Name() string              { return r.path }
func (r testRoute) Pattern() string           { return r.path }
func (r testRoute) Method() string            { return r.method }
func (r testRoute) Handler() http.HandlerFunc { return r.h }

// The metrics and the server spans name authn's own routes and no other path or
// method, and a request whose caller has gone is no error, through the chain
// main serves.
//
// okf-feature: metrics-and-traces
func TestRequestTelemetry(t *testing.T) {
	t.Setenv(telemetry.EnvMetricsEnabled, "true")
	reader := sdkmetric.NewManualReader()
	before := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(before) })

	t.Setenv(telemetry.EnvTracingEnabled, "true")
	spans := tracetest.NewSpanRecorder()
	tracerBefore := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans)))
	t.Cleanup(func() { otel.SetTracerProvider(tracerBefore) })

	leave := func() {}
	answer := func(code int) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }
	}
	h := routes.Serve([]routes.Route{
		testRoute{"/ok", http.MethodGet, answer(http.StatusOK)},
		testRoute{"/fails", http.MethodGet, answer(http.StatusInternalServerError)},
		testRoute{"/left", http.MethodGet, func(w http.ResponseWriter, _ *http.Request) {
			leave()
			w.WriteHeader(http.StatusInternalServerError)
		}},
		testRoute{"/left-ok", http.MethodGet, func(http.ResponseWriter, *http.Request) { leave() }},
	}, zerolog.Nop())
	public, _, _ := wrapListeners(h, h, h, false)

	send := func(method, path string) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		leave = cancel
		public.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, path, nil).WithContext(ctx))
	}
	send(http.MethodGet, "/ok")
	send(http.MethodGet, "/ok")
	send(http.MethodPost, "/ok")
	send(http.MethodGet, "/fails")
	send(http.MethodGet, "/left")
	send(http.MethodGet, "/left-ok")
	send(http.MethodGet, "/not-ours")
	send(http.MethodGet, "/ok/")
	send("BREW", "/not-ours")

	type row struct {
		method, route string
		code          int64
	}
	rowOf := func(set attribute.Set) row {
		m, _ := set.Value("http.request.method")
		c, _ := set.Value("http.response.status_code")
		r := row{method: m.AsString(), code: c.AsInt64()}
		if v, ok := set.Value("http.route"); ok {
			require.NotEmpty(t, v.AsString())
			r.route = v.AsString()
		}
		return r
	}
	counts, durations := map[string]map[row]int64{}, map[row]uint64{}
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &rm))
	for _, sm := range rm.ScopeMetrics {
		if sm.Scope.Name != "github.com/krateo-platformops/authn" {
			continue // otelhttp's own
		}
		for _, m := range sm.Metrics {
			switch data := m.Data.(type) {
			case metricdata.Sum[int64]:
				counts[m.Name] = map[row]int64{}
				for _, dp := range data.DataPoints {
					counts[m.Name][rowOf(dp.Attributes)] = dp.Value
				}
			case metricdata.Histogram[float64]:
				for _, dp := range data.DataPoints {
					durations[rowOf(dp.Attributes)] = dp.Count
				}
			}
		}
	}
	want := map[row]int64{
		{"GET", "/ok", 200}:      2,
		{"POST", "/ok", 405}:     1,
		{"GET", "/fails", 500}:   1,
		{"GET", "/left", 499}:    1,
		{"GET", "/left-ok", 200}: 1,
		{"GET", "", 404}:         2,
		{"_OTHER", "", 404}:      1,
	}
	assert.Equal(t, want, counts["http.server.request.count"])
	assert.Equal(t, map[row]int64{{"GET", "/fails", 500}: 1}, counts["http.server.error.count"])
	assert.Len(t, durations, len(want))
	for r, n := range want {
		assert.EqualValues(t, n, durations[r], r)
	}

	type span struct {
		name, route string
		code        int64
		err         bool
	}
	var got []span
	for _, sp := range spans.Ended() {
		s := span{name: sp.Name(), err: sp.Status().Code == codes.Error}
		for _, kv := range sp.Attributes() {
			switch kv.Key {
			case "http.route":
				s.route = kv.Value.AsString()
			case "http.response.status_code":
				s.code = kv.Value.AsInt64()
			}
		}
		got = append(got, s)
	}
	assert.Equal(t, []span{
		{"/ok", "/ok", 200, false},
		{"/ok", "/ok", 200, false},
		{"/ok", "/ok", 405, false},
		{"/fails", "/fails", 500, true},
		{"/left", "/left", 499, false},
		{"/left-ok", "/left-ok", 200, false},
		{"GET", "", 404, false},
		{"GET", "", 404, false},
		{"_OTHER", "", 404, false},
	}, got)
}
