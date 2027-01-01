package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"
	collogpb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"google.golang.org/protobuf/proto"
)

// The logs gate defaults to the master gate and can be set on its own; off,
// SetupLogs builds nothing, so every audit Emit is a no-op.
//
// okf-feature: audit-records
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
	lp, shutdown, err := SetupLogs(context.Background(), "authn", "test", "authn/audit")
	require.NoError(t, err)
	assert.Nil(t, lp, "off: no provider")
	assert.NoError(t, shutdown(context.Background()))
}

// receiver is an OTLP/HTTP logs receiver whose answer can be changed.
type receiver struct {
	*httptest.Server
	mu       sync.Mutex
	answer   func(w http.ResponseWriter, records int)
	requests []int // records of each request
	taken    []string
	actions  []string
	refused  int // audit.gap records in requests not taken
}

func took(w http.ResponseWriter, _ int) { w.Header().Set("Content-Type", "application/x-protobuf") }

func partly(rejected int64, msg string) func(http.ResponseWriter, int) {
	return func(w http.ResponseWriter, _ int) {
		b, _ := proto.Marshal(&collogpb.ExportLogsServiceResponse{
			PartialSuccess: &collogpb.ExportLogsPartialSuccess{RejectedLogRecords: rejected, ErrorMessage: msg}})
		w.Header().Set("Content-Type", "application/x-protobuf")
		_, _ = w.Write(b)
	}
}

func status(code int) func(http.ResponseWriter, int) {
	return func(w http.ResponseWriter, _ int) { w.WriteHeader(code) }
}

func newReceiver(t *testing.T, answer func(http.ResponseWriter, int)) *receiver {
	t.Helper()
	rc := &receiver{answer: answer}
	rc.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body io.Reader = req.Body
		if req.Header.Get("Content-Encoding") == "gzip" {
			body, _ = gzip.NewReader(req.Body)
		}
		b, _ := io.ReadAll(body)
		var in collogpb.ExportLogsServiceRequest
		_ = proto.Unmarshal(b, &in)
		rc.mu.Lock()
		defer rc.mu.Unlock()
		n := 0
		var texts, actions []string
		for _, rl := range in.ResourceLogs {
			for _, sl := range rl.ScopeLogs {
				for _, r := range sl.LogRecords {
					n++
					texts = append(texts, r.Body.GetStringValue())
					for _, kv := range r.Attributes {
						if kv.Key == "krateo.audit.gap.count" {
							actions = append(actions, fmt.Sprintf("%s:%d", sl.Scope.Name, kv.Value.GetIntValue()))
						}
					}
				}
			}
		}
		rec := httptest.NewRecorder()
		rc.answer(rec, n)
		rc.requests = append(rc.requests, n)
		if rec.Code == http.StatusOK {
			rc.taken, rc.actions = append(rc.taken, texts...), append(rc.actions, actions...)
		} else {
			rc.refused += len(actions)
		}
		for k, v := range rec.Header() {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	t.Cleanup(rc.Close)
	return rc
}

func (rc *receiver) set(answer func(http.ResponseWriter, int)) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rc.answer = answer
}

func (rc *receiver) seen() (requests []int, taken, gaps []string) {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return slices.Clone(rc.requests), slices.Clone(rc.taken), slices.Clone(rc.actions)
}

// lockedBuffer is a log a test reads while the queue writes to it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

// messages are the lines with that message.
func (l *lockedBuffer) messages(t *testing.T, msg string) []map[string]any {
	t.Helper()
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []map[string]any
	for _, m := range lines(t, bytes.NewBuffer(slices.Clone(l.b.Bytes()))) {
		if m["message"] == msg {
			out = append(out, m)
		}
	}
	return out
}

// auditLogTo is authn's audit pipeline to rc, with the real exporter and a
// Reporter, and the count of what the queue gave up on, by reason.
func auditLogTo(t *testing.T, rc *receiver, opts ...audit.QueueOption) (*sdklog.LoggerProvider, *lockedBuffer, func() map[string]int64) {
	t.Helper()
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", rc.URL)
	buf := &lockedBuffer{}
	current.Store(NewReporter(zerolog.New(buf)))
	t.Cleanup(func() { current.Store(nil) })
	exp, err := otlploghttp.New(context.Background(), otlploghttp.WithRetry(otlploghttp.RetryConfig{Enabled: false}))
	require.NoError(t, err)
	reader := sdkmetric.NewManualReader()
	lp := newAuditProvider(resource.Empty(), exp, "authn/audit",
		append([]audit.QueueOption{audit.WithQueueMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))}, opts...)...)
	return lp, buf, func() map[string]int64 {
		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		out := map[string]int64{}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name != audit.MetricQueueNotSent {
					continue
				}
				for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
					require.Equal(t, 1, dp.Attributes.Len(), "the reason and nothing else")
					v, _ := dp.Attributes.Value("reason")
					out[v.AsString()] += dp.Value
				}
			}
		}
		return out
	}
}

func emit(lp *sdklog.LoggerProvider, from, n int) {
	l := lp.Logger("test")
	for i := from; i < from+n; i++ {
		var r log.Record
		r.SetTimestamp(time.Now())
		r.SetBody(attribute.StringValue(fmt.Sprintf("record %d", i)))
		l.Emit(context.Background(), r)
	}
}

func ctxFor(t *testing.T, d time.Duration) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

const (
	lineFailed  = "OTLP export failed"
	lineWorks   = "OTLP export works again"
	lineDropped = "audit records dropped: the export queue was full"
)

// While the receiver is away nothing is lost: every record arrives once it is
// back, exactly once, with one line for the outage and one for its end.
//
// okf-feature: audit-records
func TestRecordsWaitForAReceiverThatIsAway(t *testing.T) {
	rc := newReceiver(t, status(http.StatusServiceUnavailable))
	lp, buf, notSent := auditLogTo(t, rc, audit.WithQueueBackoff(5*time.Millisecond, 20*time.Millisecond))
	emit(lp, 0, 50)
	require.Eventually(t, func() bool { reqs, _, _ := rc.seen(); return len(reqs) > 3 }, 10*time.Second, 5*time.Millisecond)
	rc.set(took)
	require.NoError(t, lp.ForceFlush(ctxFor(t, 10*time.Second)))
	require.NoError(t, lp.Shutdown(ctxFor(t, 10*time.Second)))

	_, taken, gaps := rc.seen()
	assert.Len(t, taken, 50)
	slices.Sort(taken)
	assert.Len(t, slices.Compact(taken), 50, "each once")
	assert.Empty(t, gaps)
	for reason, n := range notSent() { // the library counts from 0 for each reason
		assert.Zero(t, n, reason)
	}
	failed, works := buf.messages(t, lineFailed), buf.messages(t, lineWorks)
	require.Len(t, failed, 1)
	assert.Equal(t, "audit", failed[0]["signal"])
	assert.NotEmpty(t, failed[0]["endpoint"])
	assert.EqualValues(t, 0, failed[0]["recordsLost"], "a failed delivery is repeated, not lost")
	require.Len(t, works, 1)
	assert.Equal(t, "audit", works[0]["signal"])
	assert.NotEmpty(t, works[0]["endpoint"])
	assert.EqualValues(t, 0, works[0]["recordsLost"])
}

// A receiver that takes a request and rejects some of it gets the request once,
// and the rejected records are counted; with none rejected nothing is counted
// and nothing failed.
func TestAPartlyTakenRequestIsNotRepeated(t *testing.T) {
	for _, tc := range []struct {
		name     string
		rejected int64
		want     map[string]int64
		failed   int
	}{
		{"one rejected", 1, map[string]int64{"refused": 1}, 1},
		{"a message, none rejected", 0, map[string]int64{}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := newReceiver(t, partly(tc.rejected, "token=hunter2"))
			lp, buf, notSent := auditLogTo(t, rc, audit.WithQueueBackoff(time.Millisecond, time.Millisecond))
			emit(lp, 0, 1)
			require.NoError(t, lp.ForceFlush(ctxFor(t, 10*time.Second)))
			time.Sleep(50 * time.Millisecond)
			reqs, taken, _ := rc.seen()
			var records int
			for _, x := range taken {
				if x == "record 0" {
					records++
				}
			}
			assert.Equal(t, 1, records, "sent once: %v", reqs)
			assert.Equal(t, tc.want["refused"] > 0, notSent()["refused"] > 0)
			got := buf.messages(t, lineFailed)
			if tc.failed == 0 {
				assert.Empty(t, got)
			} else {
				require.NotEmpty(t, got)
				assert.EqualValues(t, 1, got[0]["recordsRejected"])
				assert.EqualValues(t, 1, got[0]["recordsLost"])
			}
			assert.NotContains(t, buf.b.String(), "hunter2")
			require.NoError(t, lp.Shutdown(ctxFor(t, 10*time.Second)))
		})
	}
}

// A request the receiver refuses outright doesn't stay in front of the others.
func TestARefusedRequestIsCountedAndTheRestGoesOn(t *testing.T) {
	rc := newReceiver(t, status(http.StatusInternalServerError))
	lp, buf, notSent := auditLogTo(t, rc, audit.WithQueueGapInterval(time.Hour))
	emit(lp, 0, 7)
	require.NoError(t, lp.ForceFlush(ctxFor(t, 10*time.Second)))
	require.EqualValues(t, 7, notSent()["refused"], "the audit.gap record that is refused too isn't counted")
	rc.set(took)
	emit(lp, 7, 3)
	require.NoError(t, lp.Shutdown(ctxFor(t, 10*time.Second)))
	_, taken, _ := rc.seen()
	assert.Subset(t, taken, []string{"record 7", "record 8", "record 9"})
	works := buf.messages(t, lineWorks)
	require.NotEmpty(t, works)
	assert.EqualValues(t, notSent()["refused"], works[0]["recordsLost"])
}

// The number of missing records reaches the trail also when the receiver
// refused the first record that said it.
func TestARefusedGapRecordKeepsItsNumber(t *testing.T) {
	rc := newReceiver(t, status(http.StatusInternalServerError))
	lp, _, notSent := auditLogTo(t, rc, audit.WithQueueGapInterval(20*time.Millisecond))
	emit(lp, 0, 7)
	// All seven refused first: the queue sends the first ones while the others are still being written.
	require.Eventually(t, func() bool { return notSent()["refused"] == 7 }, 10*time.Second, time.Millisecond)
	require.Eventually(t, func() bool { rc.mu.Lock(); defer rc.mu.Unlock(); return rc.refused > 0 }, 10*time.Second, time.Millisecond)
	rc.set(took)
	require.Eventually(t, func() bool { _, _, gaps := rc.seen(); return len(gaps) > 0 }, 10*time.Second, 5*time.Millisecond)
	require.NoError(t, lp.Shutdown(ctxFor(t, 10*time.Second)))
	_, _, gaps := rc.seen()
	var sum int64
	for _, g := range gaps {
		n, err := strconv.ParseInt(g[strings.LastIndex(g, ":")+1:], 10, 64)
		require.NoError(t, err)
		sum += n
	}
	assert.EqualValues(t, 7, sum, "the seven records: %v", gaps)
	assert.EqualValues(t, 7, notSent()["refused"])
}

// The line for a full queue counts each record once, also when the record that
// says so has to be reported again.
func TestTheLineForAFullQueueCountsOnce(t *testing.T) {
	r, buf, _ := newTestReporter(t)
	g := audit.Gap{Count: 5, Reason: audit.GapQueueFull}
	r.Gap(g, 5)
	r.Gap(g, 5)
	g.Count = 8
	r.Gap(g, 8)
	r.Gap(audit.Gap{Count: 2, Reason: audit.GapRefused}, 2)
	got := lines(t, buf)
	require.Len(t, got, 2)
	assert.EqualValues(t, 5, got[0]["recordsDropped"])
	assert.EqualValues(t, 3, got[1]["recordsDropped"])
}

// A full queue never holds up who writes a record. What didn't fit is one line
// and one audit.gap record of the request writer, with the number.
//
// okf-feature: audit-records
func TestAFullQueueHoldsNobodyUpAndSaysHowManyAreMissing(t *testing.T) {
	rc := newReceiver(t, status(http.StatusServiceUnavailable))
	lp, buf, notSent := auditLogTo(t, rc, audit.WithQueueLimits(1<<20, 10), audit.WithQueueBackoff(5*time.Millisecond, 5*time.Millisecond))
	start := time.Now()
	emit(lp, 0, 40)
	assert.Less(t, time.Since(start), time.Second, "30 records that don't fit, none waited for")
	assert.EqualValues(t, 30, notSent()["queue_full"])
	rc.set(took)
	require.Eventually(t, func() bool { _, _, gaps := rc.seen(); return len(gaps) > 0 }, 10*time.Second, 5*time.Millisecond)
	_, taken, gaps := rc.seen()
	assert.Subset(t, taken, []string{"record 0", "record 9"})
	assert.Equal(t, []string{"authn/audit:30"}, gaps)
	got := buf.messages(t, lineDropped)
	require.Len(t, got, 1)
	assert.Equal(t, "warn", got[0]["level"])
	assert.Equal(t, "audit", got[0]["signal"])
	assert.EqualValues(t, 30, got[0]["recordsDropped"])
	require.NoError(t, lp.Shutdown(ctxFor(t, 10*time.Second)))
}

// What waits is a number while the receiver is away, and 0 when nothing does.
func TestWaitingRecordsAreAMetric(t *testing.T) {
	rc := newReceiver(t, status(http.StatusServiceUnavailable))
	reader := sdkmetric.NewManualReader()
	lp, _, _ := auditLogTo(t, rc, audit.WithQueueBackoff(5*time.Millisecond, 20*time.Millisecond),
		audit.WithQueueMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))))
	waiting := func() (records int64, age float64) {
		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		records, age = -1, -1
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				switch m.Name {
				case audit.MetricQueueWaiting:
					records = m.Data.(metricdata.Gauge[int64]).DataPoints[0].Value
				case audit.MetricQueueWaitingOldestAge:
					age = m.Data.(metricdata.Gauge[float64]).DataPoints[0].Value
				}
			}
		}
		return records, age
	}
	records, age := waiting()
	assert.Zero(t, records, "from the start")
	assert.Zero(t, age)

	emit(lp, 0, 7)
	time.Sleep(20 * time.Millisecond)
	records, age = waiting()
	assert.EqualValues(t, 7, records)
	assert.Positive(t, age)

	rc.set(took)
	require.NoError(t, lp.ForceFlush(ctxFor(t, 10*time.Second)))
	records, age = waiting()
	assert.Zero(t, records)
	assert.Zero(t, age)
	require.NoError(t, lp.Shutdown(ctxFor(t, 10*time.Second)))
}

// With the receiver away, a shutdown ends within its time and says in authn's
// own log how many records were not delivered.
func TestShutdownWithoutAReceiverEndsInTime(t *testing.T) {
	rc := newReceiver(t, status(http.StatusServiceUnavailable))
	lp, buf, notSent := auditLogTo(t, rc)
	emit(lp, 0, 5)
	start := time.Now()
	_ = lp.Shutdown(ctxFor(t, 300*time.Millisecond))
	assert.Less(t, time.Since(start), 3*time.Second)
	assert.EqualValues(t, 5, notSent()["shutdown"])
	got := buf.messages(t, audit.QueueShutdownMessage)
	require.Len(t, got, 1)
	assert.Equal(t, "warn", got[0]["level"])
	assert.EqualValues(t, 5, got[0]["count"])
}

// What the queue dropped before a shutdown in the same outage is in the log too.
func TestAShutdownDuringAnOutageNamesTheDroppedRecords(t *testing.T) {
	rc := newReceiver(t, status(http.StatusServiceUnavailable))
	lp, buf, _ := auditLogTo(t, rc, audit.WithQueueLimits(1<<20, 10))
	emit(lp, 0, 40)
	_ = lp.Shutdown(ctxFor(t, 300*time.Millisecond))
	Current().Flush()
	got := buf.messages(t, lineFailed)
	require.NotEmpty(t, got)
	assert.EqualValues(t, 40, got[len(got)-1]["recordsLost"], "30 that didn't fit and 10 that waited")
	byReason := map[any]any{}
	for _, l := range buf.messages(t, audit.QueueShutdownMessage) {
		byReason[l["reason"]] = l["count"]
	}
	assert.Equal(t, map[any]any{"queue_full": float64(30), "shutdown": float64(10)}, byReason)
}

// One request holds at most audit.QueueMaxRecords records.
func TestAnExportHoldsAtMostABatch(t *testing.T) {
	rc := newReceiver(t, status(http.StatusServiceUnavailable))
	lp, _, _ := auditLogTo(t, rc, audit.WithQueueBackoff(5*time.Millisecond, 5*time.Millisecond))
	emit(lp, 0, 2*audit.QueueMaxRecords+10)
	rc.set(took)
	require.NoError(t, lp.Shutdown(ctxFor(t, 20*time.Second)))
	reqs, taken, _ := rc.seen()
	assert.Len(t, taken, 2*audit.QueueMaxRecords+10)
	assert.LessOrEqual(t, slices.Max(reqs), audit.QueueMaxRecords)
}

// The whole path with authn's own settings: SetupLogs sends to the endpoint.
func TestSetupLogsSends(t *testing.T) {
	rc := newReceiver(t, took)
	t.Setenv(EnvLogsEnabled, "true")
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", rc.URL)
	lp, shutdown, err := SetupLogs(context.Background(), "authn", "test", "authn/audit")
	require.NoError(t, err)
	emit(lp.(*sdklog.LoggerProvider), 0, 3)
	require.NoError(t, shutdown(context.Background()))
	_, taken, _ := rc.seen()
	assert.Len(t, taken, 3)
}

// What waits at most, in memory. The numbers of docs/configuration.md.
func BenchmarkFullQueueMemory(b *testing.B) {
	exp, err := otlploghttp.New(context.Background(), otlploghttp.WithEndpointURL("http://127.0.0.1:1"), otlploghttp.WithRetry(otlploghttp.RetryConfig{Enabled: false}))
	require.NoError(b, err)
	for range b.N {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		lp := newAuditProvider(resource.Empty(), exp, "authn/audit")
		em := audit.New(lp.Logger("authn/audit"), audit.WithWriter(audit.WriterRequest))
		for i := range auditQueueRecords + 1000 {
			em.Emit(context.Background(), benchEvent(i))
		}
		runtime.GC()
		runtime.ReadMemStats(&after)
		b.ReportMetric(float64(after.HeapAlloc-before.HeapAlloc)/(1<<20), "MiB-heap")
		b.ReportMetric(float64(after.Sys)/(1<<20), "MiB-sys")
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		_ = lp.Shutdown(ctx)
		cancel()
	}
}

// benchEvent is a sign-in's record as authn fills it.
func benchEvent(i int) audit.Event {
	name := fmt.Sprintf("a-person-with-a-name-%d", i)
	return audit.Event{
		Message: "credential issued", UserName: name, ActorClass: audit.ClassHuman,
		UserRoles: []string{"/organisation/platform/admins", "/organisation/platform/developers", "/organisation/another-team/readers", "krateo:principal:human"},
		Action:    "authn.login.oidc", Outcome: audit.OutcomeSuccess,
		Namespace: "krateo-system", Version: "v1", Resource: "secrets", Kind: "Secret", ObjectName: name + "-clientconfig",
		Verb: "update", HTTPMethod: http.MethodPut, StatusCode: 200, ObjectUID: "0a6fb180-4db7-47a2-8744-ff045a445fef", ObjectResourceVersion: "123456789",
		UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
		SourceIPs: []string{"203.0.113.7", "10.0.0.12"},
	}
}
