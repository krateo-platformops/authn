package telemetry

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// The logs gate defaults to the master gate and can be set on its own; off,
// SetupLogs builds nothing, so every audit Emit is a no-op.
func TestLogsGate(t *testing.T) {
	for _, tc := range []struct {
		master, logs string
		want         bool
	}{
		{"", "", false},
		{"true", "", true},
		{"true", "false", false},
		{"", "true", true},
	} {
		t.Setenv(EnvEnabled, tc.master)
		t.Setenv(EnvLogsEnabled, tc.logs)
		assert.Equal(t, tc.want, LogsEnabled(), "OTEL_ENABLED=%q OTEL_LOGS_ENABLED=%q", tc.master, tc.logs)
	}

	t.Setenv(EnvEnabled, "")
	t.Setenv(EnvLogsEnabled, "false")
	lp, shutdown, err := SetupLogs(context.Background(), "authn", "test")
	require.NoError(t, err)
	assert.Nil(t, lp, "off: no provider")
	assert.NoError(t, shutdown(context.Background()))
}

type failingExporter struct {
	sdklog.Exporter
	err error
}

func (e failingExporter) Export(context.Context, []sdklog.Record) error { return e.err }

// A failed export counts the records it lost, so a gap in the audit trail shows
// up as a number: the whole delivery, or, when the collector took it and
// rejected some, only those (as the log line does).
func TestFailedExportsAreCounted(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int64
	}{
		{"the delivery failed", errors.New("collector down"), 3},
		{"some were rejected", errors.New("OTLP partial success: too old (2 logs rejected)"), 2},
		{"a message, none rejected", errors.New("OTLP partial success: a warning (0 logs rejected)"), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			e, err := countFailures(failingExporter{err: tc.err}, mp)
			require.NoError(t, err)

			require.Error(t, e.Export(context.Background(), make([]sdklog.Record, 3)))

			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			var total int64
			for _, sm := range rm.ScopeMetrics {
				for _, m := range sm.Metrics {
					if m.Name != MetricAuditExportFailed {
						continue
					}
					for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
						total += dp.Value
						assert.Zero(t, dp.Attributes.Len(), "no attribute, so no identity")
					}
				}
			}
			assert.Equal(t, tc.want, total)
		})
	}
}

// One request holds at most audit.ExportMaxBatch records: a receiver counts one
// more request for one more record.
func TestAnExportHoldsAtMostABatch(t *testing.T) {
	for records, want := range map[int]int32{audit.ExportMaxBatch: 1, audit.ExportMaxBatch + 1: 2} {
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			requests.Add(1)
			w.Header().Set("Content-Type", "application/x-protobuf")
		}))
		t.Setenv(EnvLogsEnabled, "true")
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", srv.URL)
		lp, shutdown, err := SetupLogs(context.Background(), "authn", "test")
		require.NoError(t, err)
		l := lp.Logger("test")
		for range records {
			var r log.Record
			r.SetBody(attribute.StringValue("x"))
			l.Emit(context.Background(), r)
		}
		require.NoError(t, shutdown(context.Background()))
		srv.Close()
		assert.Equal(t, want, requests.Load(), "%d records", records)
	}
}
