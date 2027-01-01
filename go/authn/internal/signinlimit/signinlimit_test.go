package signinlimit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

type route struct{ h http.HandlerFunc }

func (route) Name() string                { return "r" }
func (route) Pattern() string             { return "/r" }
func (route) Method() string              { return http.MethodPost }
func (r route) Handler() http.HandlerFunc { return r.h }

func call(h http.HandlerFunc, body io.Reader) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h(rec, httptest.NewRequest(http.MethodPost, "/r", body))
	return rec
}

// holder is a route whose requests stay until release is called.
func holder(t *testing.T) (r route, entered chan struct{}, release func()) {
	entered, gate := make(chan struct{}, 100), make(chan struct{})
	release = sync.OnceFunc(func() { close(gate) })
	t.Cleanup(release)
	return route{func(http.ResponseWriter, *http.Request) { entered <- struct{}{}; <-gate }}, entered, release
}

// okf-feature: sign-in-limit
func TestOneMoreIsRefusedAtOnceAndTheNextIsTaken(t *testing.T) {
	var logs bytes.Buffer
	reader := sdkmetric.NewManualReader()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	l, err := New(Limits{People: 2, Services: 1}, zerolog.New(&logs))
	require.NoError(t, err)
	require.Equal(t, map[string]int64{"people": 0, "services": 0}, counts(t, reader))

	hold, entered, release := holder(t)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); call(l.Route(People, hold, nil).Handler(), nil) }()
		<-entered
	}

	var served atomic.Int32
	other := route{func(http.ResponseWriter, *http.Request) { served.Add(1) }}
	person := l.Route(People, other, nil).Handler() // another route, the same places
	for range 3 {
		rec := call(person, nil)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
		assert.Equal(t, "5", rec.Header().Get("Retry-After"))
		assert.Contains(t, rec.Body.String(), `"reason":"SignInLimitReached"`)
	}
	assert.Zero(t, served.Load(), "nothing is done for a refused sign-in")
	assert.Equal(t, http.StatusOK, call(l.Route(Services, other, nil).Handler(), nil).Code, "services have places of their own")
	assert.EqualValues(t, 1, served.Load())
	assert.Equal(t, map[string]int64{"people": 3, "services": 0}, counts(t, reader))

	release()
	wg.Wait()
	assert.Equal(t, http.StatusOK, call(person, nil).Code)

	// One line at once, and what was held back when the process stops.
	l.Flush()
	l.Flush()
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	require.Len(t, lines, 2, logs.String())
	for i, want := range []float64{1, 2} {
		var got map[string]any
		require.NoError(t, json.Unmarshal([]byte(lines[i]), &got))
		assert.Equal(t, map[string]any{"level": "warn", "cause": "SignInLimitReached", "people": want, "services": 0.0,
			"message": "sign-ins refused: the limit at a time is reached"}, got)
	}
}

func counts(t *testing.T, r sdkmetric.Reader) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, r.Collect(context.Background(), &rm))
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			require.Equal(t, "authn.signin.limit.refused", m.Name)
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				require.Equal(t, 1, dp.Attributes.Len(), "the kind and nothing else")
				k, _ := dp.Attributes.Value("kind")
				out[k.AsString()] = dp.Value
			}
		}
	}
	return out
}

func TestAPanicGivesThePlaceBack(t *testing.T) {
	l, err := New(Limits{People: 1}, zerolog.Nop())
	require.NoError(t, err)
	h := l.Route(People, route{func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }}, nil).Handler()
	for range 3 {
		assert.Panics(t, func() { call(h, nil) })
	}
}

// Many at once: never more than the limit inside, every one served or refused,
// and all places free at the end.
//
// okf-feature: sign-in-limit
func TestNeverMoreThanTheLimit(t *testing.T) {
	const limit = 4
	l, err := New(Limits{Services: limit}, zerolog.Nop())
	require.NoError(t, err)
	var in, most, ok, refused atomic.Int32
	h := l.Route(Services, route{func(http.ResponseWriter, *http.Request) {
		n := in.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		in.Add(-1)
	}}, nil).Handler()
	var wg sync.WaitGroup
	for range 500 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if call(h, strings.NewReader("x")).Code == http.StatusOK {
				ok.Add(1)
			} else {
				refused.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.LessOrEqual(t, most.Load(), int32(limit))
	assert.EqualValues(t, 500, ok.Load()+refused.Load())
	assert.Empty(t, l.places[Services])
	l.Flush()
}

// A body that is still arriving takes no place.
func TestASlowBodyHoldsNoPlace(t *testing.T) {
	l, err := New(Limits{People: 1}, zerolog.Nop())
	require.NoError(t, err)
	var got string
	h := l.Route(People, route{func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = string(b)
	}}, nil).Handler()

	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() { defer close(done); call(h, pr) }()
	_, err = pw.Write([]byte("slow ")) // returns once it is read: the request is in
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, call(h, strings.NewReader("quick")).Code)
	assert.Equal(t, "quick", got)
	_, _ = pw.Write([]byte("body"))
	_ = pw.Close()
	<-done
	assert.Equal(t, "slow body", got)
}

// The route reads the body it would read without a limit, also a longer one than
// is read ahead, and the error that ended it.
func TestTheBodyIsUnchanged(t *testing.T) {
	l, err := New(Limits{People: 1}, zerolog.Nop())
	require.NoError(t, err)
	broken := errors.New("broken")
	long := strings.Repeat("0123456789", readAhead/10+100)
	for name, tc := range map[string]struct {
		body io.Reader
		want string
		err  error
	}{
		"none":   {nil, "", nil},
		"short":  {strings.NewReader("abc"), "abc", nil},
		"long":   {strings.NewReader(long), long, nil},
		"broken": {io.MultiReader(strings.NewReader("ab"), failing{broken}), "ab", broken},
	} {
		t.Run(name, func(t *testing.T) {
			call(l.Route(People, route{func(_ http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				assert.True(t, tc.want == string(b), "the body differs")
				assert.Equal(t, tc.err, err)
			}}, nil).Handler(), tc.body)
		})
	}
}

// okf-feature: sign-in-limit
func TestLimits(t *testing.T) {
	r := route{}
	l, err := New(Limits{}, zerolog.Nop())
	require.NoError(t, err)
	require.Nil(t, l)
	l.Flush()
	_, same := l.Route(People, r, nil).(route)
	assert.True(t, same, "no limit: the route itself")

	l, err = New(Limits{People: 1}, zerolog.Nop())
	require.NoError(t, err)
	_, same = l.Route(Services, r, nil).(route)
	assert.True(t, same, "only people are limited")

	for _, bad := range []Limits{{People: -1}, {Services: -1}} {
		_, err := New(bad, zerolog.Nop())
		assert.Error(t, err)
	}
}

func TestARouteAnswersInItsOwnFormat(t *testing.T) {
	l, err := New(Limits{Services: 1}, zerolog.Nop())
	require.NoError(t, err)
	hold, entered, release := holder(t)
	done := make(chan struct{})
	go func() { defer close(done); call(l.Route(Services, hold, nil).Handler(), nil) }()
	<-entered
	rec := call(l.Route(Services, hold, func(w http.ResponseWriter, err status.CauseError) {
		assert.Equal(t, status.CauseSignInLimitReached, err.Cause)
		w.WriteHeader(http.StatusTeapot)
	}).Handler(), nil)
	assert.Equal(t, http.StatusTeapot, rec.Code)
	release()
	<-done
}
