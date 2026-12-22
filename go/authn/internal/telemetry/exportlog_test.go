package telemetry

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	collogpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

// failureCountingExporterFor is the audit exporter over e, with a meter that
// goes nowhere.
func failureCountingExporterFor(t *testing.T, e sdklog.Exporter) sdklog.Exporter {
	t.Helper()
	c, err := countFailures(e, sdkmetric.NewMeterProvider())
	require.NoError(t, err)
	return c
}

// secret is in every error's text and in no line.
const secret = "token=hunter2&user=alice@example.org"

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newTestReporter(t *testing.T) (*Reporter, *bytes.Buffer, *clock) {
	t.Helper()
	var buf bytes.Buffer
	c := &clock{t: time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)}
	r := NewReporter(zerolog.New(&buf))
	r.now = c.now
	return r, &buf, c
}

// lines are the JSON lines written, each decoded.
func lines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(l), &m), l)
		out = append(out, m)
	}
	return out
}

func failure() error {
	return &url.Error{Op: "Post", URL: "http://collector:4318/v1/logs?" + secret, Err: &net.OpError{Op: "dial", Err: errors.New("refused " + secret)}}
}

// A failed export is a JSON line with the signal, the endpoint's host and
// port and the error's class: the first of an outage at once, then at most
// one a minute carrying the number of failures it stands for.
func TestFailuresAreOneLineAMinute(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://user:pw@collector.krateo-system.svc:4318/some/path?"+secret)
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "")
	r, buf, clk := newTestReporter(t)

	r.Fail(SignalAudit, failure(), 5)
	got := lines(t, buf)
	require.Len(t, got, 1, "the first failure of an outage is a line at once")
	assert.Equal(t, "error", got[0]["level"])
	assert.Equal(t, "audit", got[0]["signal"])
	assert.Equal(t, "collector.krateo-system.svc:4318", got[0]["endpoint"], "host and port: no credentials, path or query")
	assert.Equal(t, "connect", got[0]["errorClass"])
	assert.EqualValues(t, 1, got[0]["failures"])
	assert.EqualValues(t, 5, got[0]["recordsLost"])

	buf.Reset()
	for i := 0; i < 20; i++ {
		clk.t = clk.t.Add(2 * time.Second)
		r.Fail(SignalAudit, failure(), 3)
	}
	assert.Empty(t, lines(t, buf), "repeats within a minute write nothing")

	clk.t = clk.t.Add(time.Minute)
	r.Fail(SignalAudit, failure(), 3)
	got = lines(t, buf)
	require.Len(t, got, 1)
	assert.EqualValues(t, 21, got[0]["failures"], "the count it stands for")
	assert.EqualValues(t, 5+21*3, got[0]["recordsLost"], "audit records lost over the outage")

	// Another signal has its own limit and no records count.
	buf.Reset()
	r.Fail(SignalTraces, failure(), 0)
	got = lines(t, buf)
	require.Len(t, got, 1)
	assert.Equal(t, "traces", got[0]["signal"])
	assert.NotContains(t, got[0], "recordsLost")
}

// One line when the signal works again, with how long it was down and the
// records lost; none when nothing failed.
func TestRecoveryIsOneLine(t *testing.T) {
	r, buf, clk := newTestReporter(t)
	r.OK(SignalAudit)
	assert.Empty(t, lines(t, buf), "no outage, no line")

	r.Fail(SignalAudit, context.DeadlineExceeded, 4)
	buf.Reset()
	clk.t = clk.t.Add(90 * time.Second)
	r.Fail(SignalAudit, context.DeadlineExceeded, 6)
	buf.Reset()
	clk.t = clk.t.Add(30 * time.Second)
	r.OK(SignalAudit)
	got := lines(t, buf)
	require.Len(t, got, 1)
	assert.Equal(t, "info", got[0]["level"])
	assert.Equal(t, "OTLP export works again", got[0]["message"])
	assert.EqualValues(t, 120*1000, got[0]["downFor"], "milliseconds")
	assert.EqualValues(t, 10, got[0]["recordsLost"])

	buf.Reset()
	r.OK(SignalAudit)
	assert.Empty(t, lines(t, buf), "once")
	r.Fail(SignalAudit, context.DeadlineExceeded, 1)
	assert.Len(t, lines(t, buf), 1, "a new outage is a line at once again")
}

// Records dropped from a full queue are a line with their number, at most one
// a minute; the SDK's message reaches it through the logr sink, which also
// lets the SDK's warnings (level 1) through.
func TestDroppedRecordsAreCounted(t *testing.T) {
	r, buf, clk := newTestReporter(t)
	sink := sdkSink{r}
	require.True(t, sink.Enabled(1), "the SDK's warnings are no longer discarded")
	require.False(t, sink.Enabled(2))

	logr.New(sink).V(1).Info("dropped log records", "dropped", uint64(7))
	got := lines(t, buf)
	require.Len(t, got, 1)
	assert.Equal(t, "warn", got[0]["level"])
	assert.Equal(t, "audit", got[0]["signal"])
	assert.EqualValues(t, 7, got[0]["recordsDropped"])

	buf.Reset()
	logr.New(sink).V(1).Info("dropped log records", "dropped", uint64(2))
	logr.New(sink).V(1).Info("dropped log records", "dropped", uint64(3))
	assert.Empty(t, lines(t, buf))
	clk.t = clk.t.Add(time.Minute + time.Second)
	logr.New(sink).V(1).Info("dropped log records", "dropped", uint64(1))
	got = lines(t, buf)
	require.Len(t, got, 1)
	assert.EqualValues(t, 6, got[0]["recordsDropped"], "the sum since the last line")

	// What the limit holds back is written at shutdown.
	buf.Reset()
	r.Dropped(4)
	r.Flush()
	got = lines(t, buf)
	require.Len(t, got, 1)
	assert.EqualValues(t, 4, got[0]["recordsDropped"])
}

// No line carries an error's text, a record or an identity: the secret in every
// error never appears, whatever the signal, class or path.
func TestNoLineCarriesContent(t *testing.T) {
	r, buf, clk := newTestReporter(t)
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://u:p@collector:4318/x?"+secret)
	for _, sig := range []Signal{SignalAudit, SignalTraces, SignalMetrics} {
		r.Fail(sig, fmt.Errorf("failed to send logs to http://c/v1/logs?%s: 503 Service Unavailable (body: %s)", secret, secret), 2)
		r.OK(sig)
	}
	r.sdkNote("some message", Class(errors.New(secret)))
	sdkSink{r}.Error(errors.New(secret), "an error", "key", secret)
	sdkSink{r}.Info(1, "a warning", "key", secret)
	(errorHandler{r}).Handle(errors.New(secret))
	clk.t = clk.t.Add(time.Hour)
	r.Fail(SignalAudit, errors.New(secret), 1)
	r.Flush()
	assert.NotContains(t, buf.String(), "hunter2")
	assert.NotContains(t, buf.String(), "alice")
	assert.NotContains(t, buf.String(), "u:p")
	assert.NotContains(t, buf.String(), "/x")
}

func TestClass(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{context.DeadlineExceeded, "timeout"},
		{fmt.Errorf("x: %w", context.Canceled), "canceled"},
		{&net.DNSError{Err: "no such host", Name: "collector"}, "dns"},
		{&url.Error{Op: "Post", URL: "http://c", Err: &net.OpError{Op: "dial", Err: errors.New("refused")}}, "connect"},
		{&net.OpError{Op: "read", Err: errors.New("reset")}, "network"},
		{x509.UnknownAuthorityError{}, "tls"},
		{fmt.Errorf("failed to send logs to http://c/v1/logs: 503 Service Unavailable (body: x)"), "http_5xx"},
		{fmt.Errorf("failed to send metrics to http://c/v1/metrics: 404 Not Found (body: x)"), "http_4xx"},
		{errors.New("something else"), "other"},
	} {
		assert.Equal(t, tc.want, Class(tc.err), "%v", tc.err)
	}
}

func TestHostPort(t *testing.T) {
	for in, want := range map[string]string{
		"collector.ns.svc:4318":                           "collector.ns.svc:4318",
		"http://collector.ns.svc:4318":                    "collector.ns.svc:4318",
		"https://user:pw@collector:4318/v1/logs?a=b#frag": "collector:4318",
		"http://10.0.0.5:4318":                            "10.0.0.5:4318",
		"http://[2001:db8::1]:4318/":                      "[2001:db8::1]:4318",
		"http://collector":                                "collector",
		"":                                                "",
		"http://":                                         "",
	} {
		assert.Equal(t, want, HostPort(in), in)
	}
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://general:4318")
	t.Setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "http://logs:4318")
	t.Setenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", "")
	assert.Equal(t, "logs:4318", EndpointHostPort(SignalAudit), "the signal's own variable first")
	assert.Equal(t, "general:4318", EndpointHostPort(SignalTraces))
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	assert.Equal(t, "logs:4318", EndpointHostPort(SignalAudit))
	assert.Equal(t, "localhost:4318 (default)", EndpointHostPort(SignalTraces), "none set: the exporter's default, said so")
	assert.Equal(t, "localhost:4318 (default)", EndpointHostPort(SignalMetrics))
}

// The error handler stays quiet for an error a wrapper already reported, and
// notes any other once a minute.
func TestErrorHandlerNeverRepeatsAWrappersLine(t *testing.T) {
	r, buf, _ := newTestReporter(t)
	h := errorHandler{r}
	h.Handle(&reported{errors.New("x")})
	h.Handle(fmt.Errorf("wrapped: %w", &reported{errors.New("x")}))
	h.Handle(errors.Join(errors.New("a"), &reported{errors.New("x")}))
	assert.Empty(t, lines(t, buf))
	h.Handle(errors.New("an SDK error"))
	assert.Len(t, lines(t, buf), 1)
}

type failingLogs struct {
	sdklog.Exporter
	err error
}

func (f failingLogs) Export(context.Context, []sdklog.Record) error { return f.err }

// The audit exporter reports to the installed Reporter, hands the SDK an error
// that still matches the original (errors.Is), and never blocks.
func TestAuditExporterReports(t *testing.T) {
	r, buf, _ := newTestReporter(t)
	current.Store(r)
	t.Cleanup(func() { current.Store(nil) })

	boom := errors.New("collector down")
	e := failureCountingExporterFor(t, failingLogs{err: boom})
	err := e.Export(context.Background(), make([]sdklog.Record, 3))
	require.Error(t, err)
	assert.ErrorIs(t, err, boom)
	var rep *reported
	assert.ErrorAs(t, err, &rep)
	got := lines(t, buf)
	require.Len(t, got, 1)
	assert.EqualValues(t, 3, got[0]["recordsLost"])

	// Without a Reporter nothing is written and nothing panics.
	current.Store(nil)
	assert.Error(t, e.Export(context.Background(), make([]sdklog.Record, 1)))
}

// A collector that takes a batch and rejects some of its records (OTLP
// partial_success) is a failure line with the number rejected, not the batch,
// and the class "rejected"; the collector's own message stays out of the line.
// The real OTLP/HTTP exporter talks to a fake collector, so this follows what
// the SDK actually returns.
func TestPartialSuccessIsReportedWithTheNumberRejected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.Copy(io.Discard, req.Body)
		body, err := proto.Marshal(&collogpb.ExportLogsServiceResponse{
			PartialSuccess: &collogpb.ExportLogsPartialSuccess{RejectedLogRecords: 2, ErrorMessage: "token=hunter2 rejected"},
		})
		require.NoError(t, err)
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	exp, err := otlploghttp.New(context.Background(), otlploghttp.WithEndpointURL(srv.URL), otlploghttp.WithRetry(otlploghttp.RetryConfig{}))
	require.NoError(t, err)
	t.Cleanup(func() { _ = exp.Shutdown(context.Background()) })

	r, buf, _ := newTestReporter(t)
	current.Store(r)
	t.Cleanup(func() { current.Store(nil) })
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", srv.URL)

	e := failureCountingExporterFor(t, exp)
	err = e.Export(context.Background(), make([]sdklog.Record, 3))
	require.Error(t, err, "the SDK returns a partial success as an error of the export")

	got := lines(t, buf)
	require.Len(t, got, 1)
	assert.Equal(t, "rejected", got[0]["errorClass"])
	assert.EqualValues(t, 2, got[0]["recordsRejected"])
	assert.EqualValues(t, 2, got[0]["recordsLost"], "the rejected ones, not the whole batch of 3")
	assert.NotContains(t, buf.String(), "hunter2", "the collector's message is not in the line")
}

// The three exporters word a partial success alike; the number is read from it.
func TestRejectedFromThePartialSuccessText(t *testing.T) {
	for _, tc := range []struct {
		text string
		n    int64
		ok   bool
	}{
		{"OTLP partial success: some (2 logs rejected)", 2, true},
		{"OTLP partial success: two\nlines (5 logs rejected)", 5, true},
		{"OTLP partial success: only a warning (0 logs rejected)", 0, true},
		{"OTLP partial success: empty message (7 spans rejected)", 7, true},
		{"OTLP partial success: (x) y (11 metric data points rejected)", 11, true},
		{"failed to send logs to http://c: 503 Service Unavailable (body: x)", 0, false},
	} {
		n, ok := Rejected(errors.New(tc.text))
		assert.Equal(t, tc.ok, ok, tc.text)
		assert.Equal(t, tc.n, n, tc.text)
		assert.Equal(t, tc.ok, Class(errors.New(tc.text)) == ClassRejected, tc.text)
	}
	_, ok := Rejected(nil)
	assert.False(t, ok)
}

// A message without a rejected record is no failure: nothing is lost, an outage
// before it is over, and the collector's text stays out of the log.
func TestAPartialSuccessWithoutRejectionsIsNoFailure(t *testing.T) {
	r, buf, _ := newTestReporter(t)
	current.Store(r)
	t.Cleanup(func() { current.Store(nil) })

	require.Error(t, reportLogs(errors.New("OTLP partial success: token=hunter2 is deprecated (0 logs rejected)"), make([]sdklog.Record, 3)))
	for _, l := range lines(t, buf) {
		assert.NotEqual(t, "OTLP export failed", l["message"])
	}
	assert.NotContains(t, buf.String(), "hunter2")
}
