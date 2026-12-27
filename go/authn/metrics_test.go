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
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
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

// The metrics name authn's own routes and no other path or method, and a
// request whose caller has gone is no error, through the chain main serves.
func TestRequestMetrics(t *testing.T) {
	t.Setenv(telemetry.EnvMetricsEnabled, "true")
	reader := sdkmetric.NewManualReader()
	before := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(before) })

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
}
