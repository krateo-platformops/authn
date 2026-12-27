// Package issuancetest installs an issuance.Recorder whose counters a test reads.
package issuancetest

import (
	"context"
	"testing"

	"github.com/krateo-platformops/authn/internal/issuance"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// Install makes a new Recorder that logs with log the process's one for the
// test, and returns what its counters say: their value by "<name> <listener>",
// after checking that each has the unit {request} and no other attribute.
func Install(t testing.TB, log zerolog.Logger) func() map[string]int64 {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	issuance.Install(issuance.New(log))
	t.Cleanup(func() { issuance.Install(nil) })
	return func() map[string]int64 {
		t.Helper()
		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		out := map[string]int64{}
		for _, sm := range rm.ScopeMetrics {
			require.Equal(t, "github.com/krateo-platformops/authn", sm.Scope.Name)
			for _, m := range sm.Metrics {
				require.Equal(t, "{request}", m.Unit, m.Name)
				for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
					require.Equal(t, 1, dp.Attributes.Len(), "the listener and nothing else")
					l, _ := dp.Attributes.Value("listener")
					out[m.Name+" "+l.AsString()] = dp.Value
				}
			}
		}
		return out
	}
}
