// Package issuance counts, for operators, what became of the certificates that
// requests waited for: issued by the cluster's signer, or not in time.
package issuance

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/krateo-platformops/authn/internal/answerby"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// lineEvery is how often the log line about timeouts is written at most.
const lineEvery = 10 * time.Second

// Recorder counts certificates and timeouts by the listener that took the
// request, and logs the timeouts: at most one line per lineEvery, each with the
// number it stands for. It knows nothing about whom a certificate is for. A nil
// Recorder records nothing.
type Recorder struct {
	log              zerolog.Logger
	issued, timedOut metric.Int64Counter

	mu sync.Mutex
	// issuedAt are the moments of the last minute's certificates, oldest first.
	issuedAt []time.Time
	// held and longest are the timeouts no line has reported yet: how many, and
	// the longest wait among them.
	held    int
	longest time.Duration
	// window runs for lineEvery after a line, and is nil otherwise.
	window *time.Timer
}

// New returns a Recorder that logs with log. Its counters start at 0 for both
// listeners. Call it after telemetry.Setup; with the metrics off the counters
// do nothing.
func New(log zerolog.Logger) *Recorder {
	meter := otel.Meter("github.com/krateo-platformops/authn")
	r := &Recorder{log: log}
	r.issued, _ = meter.Int64Counter(
		"authn.certificate.issued",
		metric.WithDescription("Total number of client certificates the cluster's signer issued for a request."),
		metric.WithUnit("{request}"),
	)
	r.timedOut, _ = meter.Int64Counter(
		"authn.certificate.wait.timed_out",
		metric.WithDescription("Total number of requests for which no client certificate was issued in time."),
		metric.WithUnit("{request}"),
	)
	for _, l := range []answerby.Listener{answerby.Public, answerby.Internal} {
		r.issued.Add(context.Background(), 0, by(l))
		r.timedOut.Add(context.Background(), 0, by(l))
	}
	return r
}

func by(l answerby.Listener) metric.MeasurementOption {
	return metric.WithAttributes(attribute.String("listener", string(l)))
}

// current is the process's Recorder; nil until Install.
var current atomic.Pointer[Recorder]

// Current returns the installed Recorder, nil when none.
func Current() *Recorder { return current.Load() }

// Install makes r the process's Recorder.
func Install(r *Recorder) { current.Store(r) }

// Issued records a certificate issued for a request l took. One that no request
// waits for has no listener, and isn't counted.
func (r *Recorder) Issued(l answerby.Listener) {
	if r == nil || l == "" {
		return
	}
	r.issued.Add(context.Background(), 1, by(l))
	r.mu.Lock()
	defer r.mu.Unlock()
	r.issuedAt = append(r.lastMinute(), time.Now())
}

// TimedOut records that a request l took waited that long and got no
// certificate. One without a listener isn't counted (Issued).
func (r *Recorder) TimedOut(l answerby.Listener, waited time.Duration) {
	if r == nil || l == "" {
		return
	}
	r.timedOut.Add(context.Background(), 1, by(l))
	r.mu.Lock()
	defer r.mu.Unlock()
	r.held++
	r.longest = max(r.longest, waited)
	if r.window == nil {
		r.writeAndWait()
	}
}

// Flush writes the line for the timeouts still held back, without waiting for
// the window to end. Call it when the process stops.
func (r *Recorder) Flush() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.window != nil {
		r.window.Stop()
		r.window = nil
	}
	if r.held > 0 {
		r.write()
	}
}

// writeAndWait writes the line and starts the window in which no other is
// written; what is held back meanwhile is written when it ends. r.mu is held.
func (r *Recorder) writeAndWait() {
	r.write()
	r.window = time.AfterFunc(lineEvery, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.window = nil
		if r.held > 0 {
			r.writeAndWait()
		}
	})
}

// write writes the line for the timeouts held. r.mu is held.
func (r *Recorder) write() {
	r.issuedAt = r.lastMinute()
	r.log.Warn().
		Str("cause", string(status.CauseSignerTimeout)).
		Int64("waited_seconds", int64(r.longest.Round(time.Second)/time.Second)).
		Int("count", r.held).
		Int("issued_last_minute", len(r.issuedAt)).
		Msg("certificate not issued in time")
	r.held, r.longest = 0, 0
}

// lastMinute is issuedAt without what is a minute old or older. r.mu is held.
func (r *Recorder) lastMinute() []time.Time {
	since := time.Now().Add(-time.Minute)
	old := 0
	for old < len(r.issuedAt) && !r.issuedAt[old].After(since) {
		old++
	}
	return r.issuedAt[old:]
}
