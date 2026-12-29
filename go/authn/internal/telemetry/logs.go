package telemetry

import (
	"context"
	"log/slog"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/env"
	"github.com/rs/zerolog"

	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
)

// EnvLogsEnabled gates the OTLP logs pipeline, which carries authn's audit
// records (AUDIT-4) and nothing else. Default: OTEL_ENABLED.
//
// Logs go to OTEL_EXPORTER_OTLP_LOGS_ENDPOINT when it is set, else to
// OTEL_EXPORTER_OTLP_ENDPOINT, as the OTLP exporter reads them. The chart sets
// the latter for every signal: the node-local collector agent,
// http://$(HOST_IP):4318, whose logs/audit pipeline writes krateo_audit.
const EnvLogsEnabled = "OTEL_LOGS_ENABLED"

// LogsEnabled reports whether the logs pipeline is opted in. It defaults to the
// master OTEL_ENABLED gate when OTEL_LOGS_ENABLED is unset.
func LogsEnabled() bool {
	return env.Bool(EnvLogsEnabled, Enabled())
}

// The export queue of the audit records. It holds what could not be delivered yet
// and repeats it until the receiver takes it.
const (
	// auditQueueBytes and auditQueueRecords bound what waits. The bytes are the
	// size of the records' contents, not the memory they take.
	auditQueueBytes   = 16 << 20
	auditQueueRecords = 20000
	// auditRequestBytes and audit.QueueMaxRecords bound one request.
	auditRequestBytes = 1 << 20
)

// SetupLogs builds the LoggerProvider audit records are written to, or returns
// nil and a no-op shutdown when the logs pipeline is off. A nil provider makes
// every audit Emit a no-op.
//
// scope is the instrumentation scope of the request records: the record that
// says how many records could not be delivered (audit.gap) is written with it.
//
// The provider is returned, not registered globally: authn writes no OTel logs
// other than audit records, and keeping it out of the global keeps any library
// that logs through the global provider out of the audit trail.
//
// Shut the provider down before the meter provider, so that the last counts of
// audit.MetricQueueNotSent are exported.
func SetupLogs(ctx context.Context, serviceName, version, scope string) (log.LoggerProvider, ShutdownFunc, error) {
	noop := func(context.Context) error { return nil }
	if !LogsEnabled() {
		return nil, noop, nil
	}
	res, err := resource.New(ctx, resource.WithAttributes(
		semconv.ServiceName(serviceName),
		semconv.ServiceVersion(version),
	))
	if err != nil {
		return nil, noop, err
	}
	// The queue repeats what was not delivered, so the exporter doesn't.
	exporter, err := otlploghttp.New(ctx, otlploghttp.WithRetry(otlploghttp.RetryConfig{Enabled: false}))
	if err != nil {
		return nil, noop, err
	}
	lp := newAuditProvider(res, exporter, scope)
	return lp, lp.Shutdown, nil
}

// newAuditProvider is a LoggerProvider that sends to exporter through one queue,
// which both audit writers (request and controller) share. opts are added to
// authn's own.
func newAuditProvider(res *resource.Resource, exporter sdklog.Exporter, scope string, opts ...audit.QueueOption) *sdklog.LoggerProvider {
	r := Current()
	var (
		q    *audit.Queue
		gaps *audit.Emitter
	)
	own := []audit.QueueOption{
		audit.WithQueueWriter(audit.WriterRequest),
		audit.WithQueueLimits(auditQueueBytes, auditQueueRecords),
		audit.WithQueueRequest(audit.QueueMaxRecords, auditRequestBytes),
		// Writing a record never holds up the sign-in it is about.
		audit.WithQueueWait(0),
		// The Reporter writes the lines for an outage and its end.
		audit.WithQueueStateLog(false),
		audit.WithQueueGapReporter(func(ctx context.Context, g audit.Gap) {
			r.Gap(g, q.NotSentBy(g.Reason))
			gaps.Emit(ctx, audit.GapEvent(g))
		}),
	}
	if r != nil {
		own = append(own, audit.WithQueueLogger(slog.New(queueLog{r.log})))
	}
	q = audit.NewQueue(reportingLogExporter{exporter}, append(own, opts...)...)
	r.countNotSent(q.NotSent)
	lp := sdklog.NewLoggerProvider(sdklog.WithResource(res), sdklog.WithProcessor(q))
	gaps = audit.New(lp.Logger(scope), audit.WithWriter(audit.WriterRequest))
	return lp
}

// reportingLogExporter reports each delivery of audit records.
type reportingLogExporter struct{ sdklog.Exporter }

func (e reportingLogExporter) Export(ctx context.Context, records []sdklog.Record) error {
	return report(SignalAudit, e.Exporter.Export(ctx, records))
}

// queueLog writes what the queue says itself (at shutdown, how many records it
// could not deliver) as a line of authn's log.
type queueLog struct{ log zerolog.Logger }

func (queueLog) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelWarn }

func (h queueLog) Handle(_ context.Context, rec slog.Record) error {
	ev := h.log.Warn().Str("signal", string(SignalAudit))
	rec.Attrs(func(a slog.Attr) bool {
		ev = ev.Interface(a.Key, a.Value.Any())
		return true
	})
	ev.Msg(rec.Message)
	return nil
}

func (h queueLog) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h queueLog) WithGroup(string) slog.Handler      { return h }
