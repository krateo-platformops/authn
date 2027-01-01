package signinmetrics_test

import (
	"context"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/signinmetrics"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// install is a Recorder and what its counter says, by "<state>" or
// "valid <remaining>", after checking that nothing else is in it.
func install(t *testing.T) (*signinmetrics.Recorder, func() map[string]int64) {
	t.Helper()
	reader := sdkmetric.NewManualReader()
	before := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(before) })
	return signinmetrics.New(), func() map[string]int64 {
		t.Helper()
		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		require.Len(t, rm.ScopeMetrics, 1)
		require.Equal(t, "github.com/krateo-platformops/authn", rm.ScopeMetrics[0].Scope.Name)
		require.Len(t, rm.ScopeMetrics[0].Metrics, 1)
		m := rm.ScopeMetrics[0].Metrics[0]
		require.Equal(t, "authn.signin.previous_credential", m.Name)
		require.Equal(t, "{request}", m.Unit)
		out := map[string]int64{}
		for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
			state, _ := dp.Attributes.Value("state")
			key, attributes := state.AsString(), 1
			if left, ok := dp.Attributes.Value("remaining"); ok {
				key, attributes = key+" "+left.AsString(), 2
			}
			require.Equal(t, attributes, dp.Attributes.Len(), "no other attribute")
			out[key] = dp.Value
		}
		return out
	}
}

func zeros() map[string]int64 {
	return map[string]int64{"none": 0, "ended": 0, "changed": 0, "unknown": 0,
		"valid under_15m": 0, "valid 15m_to_1h": 0, "valid 1h_to_12h": 0, "valid 12h_or_more": 0}
}

// Every series is there from the start, at 0, and a sign-in adds 1 to one.
func TestEverySignInIsInOneSeries(t *testing.T) {
	for _, tc := range []struct {
		previous storage.Previous
		want     string
	}{
		{storage.Previous{State: storage.PreviousNone}, "none"},
		{storage.Previous{State: storage.PreviousEnded}, "ended"},
		{storage.Previous{State: storage.PreviousChanged}, "changed"},
		{storage.Previous{State: storage.PreviousUnknown}, "unknown"},
		{storage.Previous{}, "unknown"},
		{storage.Previous{State: "alice"}, "unknown"},
		{storage.Previous{State: storage.PreviousValid, Left: time.Nanosecond}, "valid under_15m"},
		{storage.Previous{State: storage.PreviousValid, Left: 15*time.Minute - 1}, "valid under_15m"},
		{storage.Previous{State: storage.PreviousValid, Left: 15 * time.Minute}, "valid 15m_to_1h"},
		{storage.Previous{State: storage.PreviousValid, Left: time.Hour - 1}, "valid 15m_to_1h"},
		{storage.Previous{State: storage.PreviousValid, Left: time.Hour}, "valid 1h_to_12h"},
		{storage.Previous{State: storage.PreviousValid, Left: 12*time.Hour - 1}, "valid 1h_to_12h"},
		{storage.Previous{State: storage.PreviousValid, Left: 12 * time.Hour}, "valid 12h_or_more"},
		{storage.Previous{State: storage.PreviousValid, Left: 8760 * time.Hour}, "valid 12h_or_more"},
	} {
		r, counts := install(t)
		want := zeros()
		require.Equal(t, want, counts())
		r.SignedIn(tc.previous)
		want[tc.want] = 1
		assert.Equal(t, want, counts(), "%+v", tc.previous)
	}
}
