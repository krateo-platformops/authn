package telemetry

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
)

// Signal is a kind of telemetry authn exports over OTLP.
type Signal string

const (
	// SignalAudit is the audit records (OTLP logs).
	SignalAudit Signal = "audit"
	// SignalTraces is the traces.
	SignalTraces Signal = "traces"
	// SignalMetrics is the metrics.
	SignalMetrics Signal = "metrics"
)

// repeatEvery is how often a signal that keeps failing is reported again: the
// first failure of an outage is a line at once, then at most one line a minute
// carrying the number of failures it stands for.
const repeatEvery = time.Minute

// Reporter writes what goes wrong with the OTLP export as authn's own JSON log
// lines, instead of the SDK's plain text on stderr:
//
//   - a failed export: level error, the signal, the endpoint's host and port,
//     and the error's class (Class), never its text, which may carry a URL or
//     a response body; at most one line a minute per signal, with the count of
//     failures it stands for;
//   - one line when the signal works again, with how long it was down and, for
//     audit records, how many were lost;
//   - one line, with the number, when audit records were dropped because the
//     export queue was full.
//
// No record's content and no identity is ever in a line, and reporting never
// blocks or fails what is being exported: the lines are written from the
// exporter's own goroutine.
type Reporter struct {
	log zerolog.Logger
	now func() time.Time

	mu   sync.Mutex
	sig  map[Signal]*outage
	drop limiter
	sdk  limiter
}

// outage is what is known of one signal's failures.
type outage struct {
	failing  bool
	since    time.Time
	lastLine time.Time
	failures int   // since the last line
	lost     int64 // records, for the whole outage
	class    string
}

// limiter holds a count back to at most one line a repeatEvery.
type limiter struct {
	lastLine time.Time
	pending  int64
	said     bool
}

// take adds n and reports whether a line may be written now, with the count it
// stands for (the pending ones reset).
func (l *limiter) take(now time.Time, n int64) (int64, bool) {
	l.pending += n
	if l.said && now.Sub(l.lastLine) < repeatEvery {
		return 0, false
	}
	l.said, l.lastLine = true, now
	total := l.pending
	l.pending = 0
	return total, true
}

// NewReporter returns a Reporter writing to log.
func NewReporter(log zerolog.Logger) *Reporter {
	return &Reporter{log: log, now: time.Now, sig: map[Signal]*outage{}}
}

// Fail records that an export of signal failed with err, losing lost records
// (0 when not counted).
func (r *Reporter) Fail(signal Signal, err error, lost int) {
	if r == nil {
		return
	}
	class := Class(err)
	gone := lostRecords(err, lost)
	rejected, partial := Rejected(err)
	r.mu.Lock()
	o := r.outageOf(signal)
	now := r.now()
	o.failures++
	o.lost += gone
	o.class = class
	say := false
	if !o.failing {
		o.failing, o.since, say = true, now, true
	} else if now.Sub(o.lastLine) >= repeatEvery {
		say = true
	}
	failures := o.failures
	if say {
		o.lastLine, o.failures = now, 0
	}
	total := o.lost
	r.mu.Unlock()
	if !say {
		return
	}
	ev := r.log.Error().Str("signal", string(signal)).Str("endpoint", EndpointHostPort(signal)).
		Str("errorClass", class).Int("failures", failures)
	if signal == SignalAudit {
		ev = ev.Int64("recordsLost", total)
	}
	if partial {
		ev = ev.Int64("recordsRejected", rejected)
	}
	ev.Msg("OTLP export failed")
}

// OK records that an export of signal worked. After a failure it writes the
// one line saying so.
func (r *Reporter) OK(signal Signal) {
	if r == nil {
		return
	}
	r.mu.Lock()
	o := r.outageOf(signal)
	if !o.failing {
		r.mu.Unlock()
		return
	}
	down, failures, lost := r.now().Sub(o.since), o.failures, o.lost
	*o = outage{}
	r.mu.Unlock()
	ev := r.log.Info().Str("signal", string(signal)).Str("endpoint", EndpointHostPort(signal)).
		Dur("downFor", down.Round(time.Second)).Int("failuresSinceLastLine", failures)
	if signal == SignalAudit {
		ev = ev.Int64("recordsLost", lost)
	}
	ev.Msg("OTLP export works again")
}

// Dropped records that n audit records were dropped because the export queue
// was full.
func (r *Reporter) Dropped(n uint64) {
	if r == nil || n == 0 {
		return
	}
	r.mu.Lock()
	total, say := r.drop.take(r.now(), int64(min(n, uint64(1<<62)))) // #nosec G115 -- bounded
	r.mu.Unlock()
	if !say {
		return
	}
	r.log.Warn().Str("signal", string(SignalAudit)).Int64("recordsDropped", total).
		Msg("audit records dropped: the export queue was full")
}

// sdkNote is a message of the SDK that isn't an export failure: its fixed text
// (never its values), at most once a minute.
func (r *Reporter) sdkNote(msg, class string) {
	r.mu.Lock()
	n, say := r.sdk.take(r.now(), 1)
	r.mu.Unlock()
	if !say {
		return
	}
	ev := r.log.Warn().Int64("occurrences", n)
	if class != "" {
		ev = ev.Str("errorClass", class)
	}
	ev.Str("sdkMessage", truncate(msg, 120)).Msg("OpenTelemetry SDK message")
}

// Flush writes the lines still held back by the one-a-minute limit. Called at
// shutdown, so a count isn't lost with the process.
func (r *Reporter) Flush() {
	if r == nil {
		return
	}
	r.mu.Lock()
	dropped, noted := r.drop.pending, r.sdk.pending
	r.drop.pending, r.sdk.pending = 0, 0
	type held struct {
		s        Signal
		failures int
		lost     int64
		class    string
	}
	var open []held
	for s, o := range r.sig {
		if o.failing && o.failures > 0 {
			open = append(open, held{s, o.failures, o.lost, o.class})
			o.failures = 0
		}
	}
	r.mu.Unlock()
	if dropped > 0 {
		r.log.Warn().Str("signal", string(SignalAudit)).Int64("recordsDropped", dropped).
			Msg("audit records dropped: the export queue was full")
	}
	if noted > 0 {
		r.log.Warn().Int64("occurrences", noted).Msg("OpenTelemetry SDK message")
	}
	for _, h := range open {
		ev := r.log.Error().Str("signal", string(h.s)).Str("endpoint", EndpointHostPort(h.s)).
			Str("errorClass", h.class).Int("failures", h.failures)
		if h.s == SignalAudit {
			ev = ev.Int64("recordsLost", h.lost)
		}
		ev.Msg("OTLP export failed")
	}
}

func (r *Reporter) outageOf(s Signal) *outage {
	o := r.sig[s]
	if o == nil {
		o = &outage{}
		r.sig[s] = o
	}
	return o
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// statusInError reads the HTTP status an OTLP exporter's error carries ("...:
// 503 Service Unavailable ..."): only the three digits, never the text around
// them, which names the URL and may hold a response body.
var statusInError = regexp.MustCompile(`: ([1-5][0-9][0-9]) `)

// ClassRejected is the class of a partial success: the collector took the
// request and rejected some of its records.
const ClassRejected = "rejected"

// partialSuccess matches the error the OTLP/HTTP exporters return for a 2xx
// answer whose partial_success says records were rejected ("OTLP partial
// success: <collector's message> (N logs rejected)"); their error type is
// internal to the SDK, so the text is read, and only the number is kept, never
// the collector's message.
var partialSuccess = regexp.MustCompile(`(?s)OTLP partial success: .* \(([0-9]+) [a-z ]+ rejected\)`)

// lostRecords is how many of a batch an export that ended with err lost: none
// without an error, the rejected ones on a partial success, else all of them.
// The log line and the authn.audit.export.failed counter both count with it.
func lostRecords(err error, batch int) int64 {
	if err == nil {
		return 0
	}
	if rejected, partial := Rejected(err); partial {
		return rejected
	}
	return int64(batch)
}

// Rejected is the number of records the collector rejected, when err says so.
func Rejected(err error) (int64, bool) {
	if err == nil {
		return 0, false
	}
	m := partialSuccess.FindStringSubmatch(err.Error())
	if m == nil {
		return 0, false
	}
	n, perr := strconv.ParseInt(m[1], 10, 64)
	if perr != nil {
		return 0, false
	}
	return n, true
}

// Class is the class of an export error: a fixed word, never the error's text
// (which may carry the endpoint's URL, a query or a response body).
func Class(err error) string {
	var (
		dns   *net.DNSError
		unk   x509.UnknownAuthorityError
		inv   x509.CertificateInvalidError
		host  x509.HostnameError
		netEr net.Error
		opEr  *net.OpError
	)
	switch {
	case err == nil:
		return ""
	case partialSuccess.MatchString(err.Error()):
		return ClassRejected
	case errors.As(err, &dns):
		return "dns"
	case errors.As(err, &unk), errors.As(err, &inv), errors.As(err, &host), strings.Contains(err.Error(), "tls:"):
		return "tls"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.As(err, &netEr) && netEr.Timeout():
		return "timeout"
	case errors.As(err, &opEr) && opEr.Op == "dial":
		return "connect"
	case errors.As(err, &opEr):
		return "network"
	}
	if m := statusInError.FindStringSubmatch(err.Error()); m != nil {
		return "http_" + m[1][:1] + "xx"
	}
	return "other"
}

// endpointEnv are the standard variables an exporter reads its endpoint from,
// the signal's own first.
var endpointEnv = map[Signal][]string{
	SignalAudit:   {"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", EnvOTLPEndpoint},
	SignalTraces:  {"OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", EnvOTLPEndpoint},
	SignalMetrics: {"OTEL_EXPORTER_OTLP_METRICS_ENDPOINT", EnvOTLPEndpoint},
}

// EndpointHostPort is the host and port signal's exporter sends to, from the
// same variables the exporter reads: no scheme, no credentials, no path and
// no query. When no variable is set the exporter sends to its default, and the
// answer says so: an empty field would hide the very mistake it is there for.
// "" only when a variable is set and can't be read.
func EndpointHostPort(signal Signal) string {
	for _, k := range endpointEnv[signal] {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return HostPort(v)
		}
	}
	return DefaultEndpoint + " (default)"
}

// DefaultEndpoint is where the OTLP/HTTP exporters send when no endpoint is set.
const DefaultEndpoint = "localhost:4318"

// HostPort is the host and port of an OTLP endpoint value, which may lack its
// scheme ("collector:4318"). "" when it can't be read.
func HostPort(raw string) string {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	return u.Host // url.URL.Host never holds the userinfo
}

// current is the Reporter the exporters report to; nil until Install.
var current atomic.Pointer[Reporter]

// Current returns the installed Reporter, nil when none.
func Current() *Reporter { return current.Load() }

// Install makes r the Reporter of every export (the wrappers below), the
// OpenTelemetry error handler and the logger of the SDK's own messages, so
// nothing of the SDK reaches stderr as plain text. Call it before Setup, and
// only when a signal is on: with none, nothing is registered globally.
func Install(r *Reporter) {
	current.Store(r)
	otel.SetErrorHandler(errorHandler{r})
	otel.SetLogger(logr.New(sdkSink{r}))
}

// reported marks an error a wrapper below has already turned into a line, so
// the error handler, which sees the same error afterwards, stays quiet.
type reported struct{ err error }

func (e *reported) Error() string { return e.err.Error() }
func (e *reported) Unwrap() error { return e.err }

type errorHandler struct{ r *Reporter }

func (h errorHandler) Handle(err error) {
	var rep *reported
	if err == nil || errors.As(err, &rep) {
		return
	}
	h.r.sdkNote("OpenTelemetry error", Class(err))
}

// sdkSink is the SDK's logr sink: its "dropped log records" message becomes the
// audit drop line with its number, anything else a rate-limited note of its
// fixed text. Values are never written.
type sdkSink struct{ r *Reporter }

const droppedMessage = "dropped log records"

func (s sdkSink) Init(logr.RuntimeInfo) {}

// Enabled lets the SDK's warnings (level 1) through: the default logger drops
// them, which is why a full queue left no trace.
func (s sdkSink) Enabled(level int) bool { return level <= 1 }

func (s sdkSink) Info(_ int, msg string, kv ...any) {
	if msg == droppedMessage {
		for i := 0; i+1 < len(kv); i += 2 {
			if k, _ := kv[i].(string); k == "dropped" {
				switch v := kv[i+1].(type) {
				case uint64:
					s.r.Dropped(v)
				case int64:
					s.r.Dropped(uint64(max(v, 0))) // #nosec G115 -- non-negative
				case int:
					s.r.Dropped(uint64(max(v, 0))) // #nosec G115 -- non-negative
				}
			}
		}
		return
	}
	s.r.sdkNote(msg, "")
}

func (s sdkSink) Error(err error, msg string, _ ...any) { s.r.sdkNote(msg, Class(err)) }
func (s sdkSink) WithValues(...any) logr.LogSink        { return s }
func (s sdkSink) WithName(string) logr.LogSink          { return s }

// report turns the result of one export into lines, and marks a failure as
// reported.
func report(signal Signal, err error, lost int) error {
	r := Current()
	if err == nil {
		r.OK(signal)
		return nil
	}
	if n, partial := Rejected(err); partial && n == 0 && r != nil {
		// The collector took everything and has something to say: not a failure.
		r.OK(signal)
		r.sdkNote("OTLP collector sent a message without rejecting a record", "")
		return &reported{err}
	}
	r.Fail(signal, err, lost)
	return &reported{err}
}

// reportingSpanExporter reports each export of spans.
type reportingSpanExporter struct{ sdktrace.SpanExporter }

func (e reportingSpanExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	return report(SignalTraces, e.SpanExporter.ExportSpans(ctx, spans), 0)
}

// reportingMetricExporter reports each export of metrics.
type reportingMetricExporter struct{ sdkmetric.Exporter }

func (e reportingMetricExporter) Export(ctx context.Context, rm *metricdata.ResourceMetrics) error {
	return report(SignalMetrics, e.Exporter.Export(ctx, rm), 0)
}

// reportLogs is what the audit exporter does after an export: the failed
// records are lost, and the line says how many.
func reportLogs(err error, records []sdklog.Record) error {
	return report(SignalAudit, err, len(records))
}
