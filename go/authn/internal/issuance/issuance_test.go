package issuance_test

import (
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/krateo-platformops/authn/internal/answerby"
	"github.com/krateo-platformops/authn/internal/issuance"
	"github.com/krateo-platformops/authn/internal/issuance/issuancetest"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Both counters are there from the start, at 0 for both listeners, and count by
// the listener. What no request waits for isn't counted.
func TestCounters(t *testing.T) {
	counts := issuancetest.Install(t, zerolog.Nop())
	assert.Equal(t, map[string]int64{
		"authn.certificate.issued public": 0, "authn.certificate.issued internal": 0,
		"authn.certificate.wait.timed_out public": 0, "authn.certificate.wait.timed_out internal": 0,
	}, counts())

	r := issuance.Current()
	r.Issued(answerby.Public)
	r.Issued(answerby.Public)
	r.Issued(answerby.Internal)
	r.Issued("")
	r.TimedOut(answerby.Internal, time.Second)
	r.TimedOut("", time.Second)
	assert.Equal(t, map[string]int64{
		"authn.certificate.issued public": 2, "authn.certificate.issued internal": 1,
		"authn.certificate.wait.timed_out public": 0, "authn.certificate.wait.timed_out internal": 1,
	}, counts())
}

// lines are the lines written so far.
func lines(t *testing.T, logs *logtest.Buffer) []map[string]any {
	t.Helper()
	synctest.Wait()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(logs.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(l), &m))
		out = append(out, m)
	}
	return out
}

// line is the whole line: these fields and no other. Alerts are built on them.
func line(waited, count, issued float64) map[string]any {
	return map[string]any{"level": "warn", "message": "certificate not issued in time", "cause": "SignerTimeout",
		"waited_seconds": waited, "count": count, "issued_last_minute": issued}
}

// The first timeout is a line at once. Those of the next 10 seconds are one line
// when these end, though no other timeout follows; then the next is a line at
// once again.
func TestAtMostOneLineInTenSeconds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs, log := logtest.Capture()
		r := issuance.New(log)

		r.TimedOut(answerby.Public, 40*time.Second)
		require.Equal(t, []map[string]any{line(40, 1, 0)}, lines(t, logs))

		time.Sleep(3 * time.Second)
		r.TimedOut(answerby.Internal, 9600*time.Millisecond)
		time.Sleep(3 * time.Second)
		r.TimedOut(answerby.Public, 7*time.Second)
		time.Sleep(4*time.Second - time.Millisecond)
		require.Len(t, lines(t, logs), 1, "held back")
		time.Sleep(time.Millisecond)
		got := lines(t, logs)
		require.Len(t, got, 2, "written when the 10 seconds end")
		assert.Equal(t, line(10, 2, 0), got[1], "the longest wait of the two, rounded")

		// That line begins 10 seconds of its own.
		time.Sleep(9 * time.Second)
		r.TimedOut(answerby.Public, 40*time.Second)
		require.Len(t, lines(t, logs), 2)
		time.Sleep(time.Second)
		require.Len(t, lines(t, logs), 3)

		time.Sleep(time.Hour)
		require.Len(t, lines(t, logs), 3, "nothing held, no line")
		r.TimedOut(answerby.Public, 40*time.Second)
		require.Len(t, lines(t, logs), 4, "at once again")
	})
}

// issued_last_minute is counted when the line is written.
func TestIssuedLastMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs, log := logtest.Capture()
		r := issuance.New(log)
		r.Issued(answerby.Public)
		time.Sleep(30 * time.Second)
		r.Issued(answerby.Internal)
		r.Issued(answerby.Public)
		time.Sleep(30*time.Second - time.Millisecond)
		r.TimedOut(answerby.Public, 40*time.Second)
		r.TimedOut(answerby.Public, 40*time.Second)
		time.Sleep(10 * time.Second)
		time.Sleep(30 * time.Second)
		r.TimedOut(answerby.Public, 40*time.Second)
		got := lines(t, logs)
		require.Len(t, got, 3)
		assert.Equal(t, line(40, 1, 3), got[0])
		assert.Equal(t, line(40, 1, 2), got[1], "the first is older than a minute by now")
		assert.Equal(t, line(40, 1, 0), got[2])
	})
}

// What is held back when the process stops is written, once.
func TestFlush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs, log := logtest.Capture()
		r := issuance.New(log)
		r.Flush()
		require.Empty(t, lines(t, logs))

		r.TimedOut(answerby.Public, 40*time.Second)
		r.TimedOut(answerby.Public, 40*time.Second)
		r.Flush()
		r.Flush()
		require.Equal(t, []map[string]any{line(40, 1, 0), line(40, 1, 0)}, lines(t, logs))
		time.Sleep(time.Minute)
		require.Len(t, lines(t, logs), 2)
	})
}

// No timeout is lost or reported twice when many end together.
func TestConcurrentTimeouts(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logs, log := logtest.Capture()
		r := issuance.New(log)
		var wg sync.WaitGroup
		for i := range 200 {
			wg.Go(func() {
				time.Sleep(time.Duration(i) * 100 * time.Millisecond)
				r.Issued(answerby.Public)
				r.TimedOut(answerby.Public, time.Second)
			})
		}
		wg.Wait()
		time.Sleep(time.Minute)
		var total float64
		got := lines(t, logs)
		for _, l := range got {
			total += l["count"].(float64)
		}
		assert.EqualValues(t, 200, total)
		assert.LessOrEqual(t, len(got), 4, "20 seconds of timeouts")
	})
}

// Without a Recorder installed nothing is recorded, and nothing fails.
func TestNoRecorder(t *testing.T) {
	require.Nil(t, issuance.Current())
	issuance.Current().Issued(answerby.Public)
	issuance.Current().TimedOut(answerby.Public, time.Second)
	issuance.Current().Flush()
}
