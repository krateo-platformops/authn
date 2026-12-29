// Package signinlimit bounds how many sign-ins a process works on at a time.
// One more is answered at once, 503 with Retry-After, instead of making all of
// them wait.
package signinlimit

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/encode"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// Kind is who signs in. Each kind has a limit of its own, so that services
// can't take the places of people, nor people those of services.
type Kind string

const (
	People   Kind = "people"
	Services Kind = "services"
)

const (
	// lineEvery is how often the log line about refusals is written at most.
	lineEvery = 10 * time.Second
	// readAhead is how much of a request's body is read before the request takes
	// a place. No sign-in's body is near it.
	readAhead = 1 << 20
)

// Limits is how many sign-ins of each kind are worked on at a time. 0 is no
// limit.
type Limits struct{ People, Services int }

// Limiter holds the places of one process. All listeners share it. A nil
// Limiter limits nothing.
type Limiter struct {
	places  map[Kind]chan struct{}
	refused metric.Int64Counter
	log     zerolog.Logger

	mu sync.Mutex
	// held are the refusals no line has reported yet.
	held map[Kind]int
	// window runs for lineEvery after a line, and is nil otherwise.
	window *time.Timer
}

// New returns the Limiter of l, nil when l limits nothing. Its counter starts at
// 0 for each limited kind. Call it after telemetry.Setup.
func New(l Limits, log zerolog.Logger) (*Limiter, error) {
	lim := &Limiter{places: map[Kind]chan struct{}{}, held: map[Kind]int{}, log: log}
	for _, k := range []struct {
		kind Kind
		n    int
	}{{People, l.People}, {Services, l.Services}} {
		if k.n < 0 {
			return nil, fmt.Errorf("the limit of sign-ins at a time for %s is %d: it must be 0 (none) or more", k.kind, k.n)
		}
		if k.n > 0 {
			lim.places[k.kind] = make(chan struct{}, k.n)
		}
	}
	if len(lim.places) == 0 {
		return nil, nil
	}
	lim.refused, _ = otel.Meter("github.com/krateo-platformops/authn").Int64Counter(
		"authn.signin.limit.refused",
		metric.WithDescription("Total number of sign-ins refused because the limit of sign-ins at a time was reached."),
		metric.WithUnit("{request}"),
	)
	for k := range lim.places {
		lim.refused.Add(context.Background(), 0, by(k))
	}
	return lim, nil
}

func by(k Kind) metric.MeasurementOption {
	return metric.WithAttributes(attribute.String("kind", string(k)))
}

// Refuser answers a sign-in that got no place, in its route's own format.
type Refuser func(http.ResponseWriter, status.CauseError)

// Route is r, served only while kind has a place free. refuse answers
// otherwise; nil answers as every route's failures are.
func (l *Limiter) Route(kind Kind, r routes.Route, refuse Refuser) routes.Route {
	if l == nil || l.places[kind] == nil {
		return r
	}
	if refuse == nil {
		refuse = func(w http.ResponseWriter, err status.CauseError) { _ = encode.Refusal(w, err) }
	}
	return limited{Route: r, l: l, kind: kind, refuse: refuse}
}

type limited struct {
	routes.Route
	l      *Limiter
	kind   Kind
	refuse Refuser
}

func (r limited) Handler() http.HandlerFunc {
	next, places := r.Route.Handler(), r.l.places[r.kind]
	return func(wri http.ResponseWriter, req *http.Request) {
		// A body that arrives slowly is waited for without a place.
		readBody(req)
		select {
		case places <- struct{}{}:
		default:
			r.l.refusedOne(r.kind)
			r.refuse(wri, status.SignInLimitReached())
			return
		}
		// Deferred, so that a handler that panics gives its place back too.
		defer func() { <-places }()
		next(wri, req)
	}
}

// readBody reads up to readAhead of req's body, and leaves req with a body that
// reads the same: what was read, then the error that ended it or the rest.
func readBody(req *http.Request) {
	if req.Body == nil || req.Body == http.NoBody {
		return
	}
	body := req.Body
	head, err := io.ReadAll(io.LimitReader(body, readAhead))
	rest := io.Reader(body)
	if err != nil {
		rest = failing{err}
	}
	req.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), rest), body}
}

type failing struct{ err error }

func (f failing) Read([]byte) (int, error) { return 0, f.err }

func (l *Limiter) refusedOne(k Kind) {
	l.refused.Add(context.Background(), 1, by(k))
	l.mu.Lock()
	defer l.mu.Unlock()
	l.held[k]++
	if l.window == nil {
		l.writeAndWait()
	}
}

// Flush writes the line for the refusals still held back. Call it when the
// process stops.
func (l *Limiter) Flush() {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.window != nil {
		l.window.Stop()
		l.window = nil
	}
	l.write()
}

// writeAndWait writes the line and starts the window in which no other is
// written; what is held back meanwhile is written when it ends. l.mu is held.
func (l *Limiter) writeAndWait() {
	l.write()
	var own *time.Timer
	own = time.AfterFunc(lineEvery, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.window != own {
			return // Flush ended this window
		}
		l.window = nil
		if len(l.held) > 0 {
			l.writeAndWait()
		}
	})
	l.window = own
}

// write writes the line for the refusals held, if any. It names nobody. l.mu is
// held.
func (l *Limiter) write() {
	if len(l.held) == 0 {
		return
	}
	l.log.Warn().
		Str("cause", string(status.CauseSignInLimitReached)).
		Int("people", l.held[People]).
		Int("services", l.held[Services]).
		Msg("sign-ins refused: the limit at a time is reached")
	clear(l.held)
}
