package auditlog

import (
	"context"
	"sync"
	"time"

	"github.com/krateo-platformops/audit"
)

// The flood limit of refused sign-ins whose caller is unknown (authn#254).
const (
	// LimitWindow is how long a group counts its attempts.
	LimitWindow = time.Minute
	// LimitBurst is how many attempts of a group, in one window, are written
	// as records of their own; the rest are counted into one summary.
	LimitBurst = 5
	// LimitGroups caps the groups a process holds at once. A group is dropped
	// when its window ends, so the cap is reached only by attempts against
	// that many different accounts within one window. Past it, an attempt of a
	// further account joins the group of its action and reason with no
	// account (its record and its summary name none), so memory stays bounded
	// and no attempt goes unrecorded.
	LimitGroups = 4096

	sweepEvery = LimitWindow / 6
	// flushWait bounds the wait for hand-offs at shutdown.
	flushWait = 5 * time.Second
)

// groupKey is what attempts have in common: everything a summary states is
// true of each of them. All unknown callers of one action and reason share
// one group (target ""); bad_credentials adds the account.
type groupKey struct{ action, reason, target string }

type group struct {
	start   time.Time
	written int
	// counted attempts have no record of their own; first and last are the
	// times of the first and the last of them.
	counted     int64
	first, last time.Time
	// verb is the lowercase method of the group's route, the one request fact a
	// summary keeps (the schema's verb).
	verb string
}

// limiter groups refused attempts and counts the ones past the burst. It is
// per process: a reader adds the summaries of every process. A crash loses the
// count not yet written. It limits what is recorded, not what is accepted: a
// summary makes a flood visible, it doesn't stop one.
type limiter struct {
	now    func() time.Time
	window time.Duration
	burst  int
	cap    int
	emit   func(audit.Event)

	mu     sync.Mutex
	groups map[groupKey]*group
}

func newLimiter(now func() time.Time, emit func(audit.Event)) *limiter {
	return &limiter{now: now, window: LimitWindow, burst: LimitBurst, cap: LimitGroups, emit: emit,
		groups: map[groupKey]*group{}}
}

// admit decides one attempt, ev, an individual record of an unknown caller. It
// returns the event to write and true, or false when the attempt is counted.
// A group of the attempt whose window has ended is closed first, and its
// summary written.
func (l *limiter) admit(ev audit.Event, now time.Time) (audit.Event, bool) {
	key := groupKey{action: ev.Action, reason: ev.DenialReason, target: ev.AffectedUser}

	var closed []audit.Event
	l.mu.Lock()
	g := l.live(key, now, &closed)
	if g == nil && key.target != "" && len(l.groups) >= l.cap {
		// At the cap: the attempt joins the group of its action and reason
		// with no account, and its record names none.
		key.target = ""
		ev.AffectedUser, ev.AffectedUserUID = "", ""
		g = l.live(key, now, &closed)
	}
	if g == nil {
		g = &group{start: now, verb: ev.Verb}
		l.groups[key] = g
	}
	write := g.written < l.burst
	if write {
		g.written++
	} else {
		// Attempts are handed off independently, so one may arrive with an
		// older time than the one before: first is the earliest, last the latest.
		if g.counted == 0 || now.Before(g.first) {
			g.first = now
		}
		if now.After(g.last) {
			g.last = now
		}
		g.counted++
	}
	l.mu.Unlock()

	for _, s := range closed {
		l.emit(s)
	}
	return ev, write
}

// live is key's group while its window runs. One whose window has ended is
// closed: removed, and its summary, if it counted anything, appended to
// closed. l.mu is held.
func (l *limiter) live(key groupKey, now time.Time, closed *[]audit.Event) *group {
	g := l.groups[key]
	if g == nil {
		return nil
	}
	if now.Sub(g.start) < l.window {
		return g
	}
	delete(l.groups, key)
	if s, ok := summary(key, g); ok {
		*closed = append(*closed, s)
	}
	return nil
}

// summary is the one record of the attempts a group counted: how many, and
// when the first and the last were. It names the group's action, reason and
// account, and none of a request's facts: it stands for many.
func summary(key groupKey, g *group) (audit.Event, bool) {
	if g.counted == 0 {
		return audit.Event{}, false
	}
	return audit.Event{
		Action:       key.action,
		Outcome:      audit.OutcomeDenied,
		DenialReason: key.reason,
		Message:      msgSignInRepeated,
		Verb:         g.verb,
		AffectedUser: key.target,
		Preview:      audit.PreviewFalse,
		Repeated:     &audit.Repeated{Count: g.counted, First: g.first, Last: g.last},
	}, true
}

// sweep closes every group whose window has ended and writes the summaries.
func (l *limiter) sweep() {
	now := l.now()
	var closed []audit.Event
	l.mu.Lock()
	for key := range l.groups {
		l.live(key, now, &closed)
	}
	l.mu.Unlock()
	for _, s := range closed {
		l.emit(s)
	}
}

// flush closes every group, window ended or not, and writes the summaries:
// the process is stopping, and a count not written is a count lost.
func (l *limiter) flush() {
	var closed []audit.Event
	l.mu.Lock()
	for key, g := range l.groups {
		delete(l.groups, key)
		if s, ok := summary(key, g); ok {
			closed = append(closed, s)
		}
	}
	l.mu.Unlock()
	for _, s := range closed {
		l.emit(s)
	}
}

// Run writes the summaries of ended windows until ctx ends, so a flood that
// stops is still reported, without waiting for another attempt.
func (r *Recorder) Run(ctx context.Context) {
	if r == nil || r.lim == nil {
		return
	}
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.lim.sweep()
		}
	}
}

// FlushSummaries writes every pending summary now. Call it on a graceful
// shutdown, after the listeners stopped and before the audit pipeline is
// flushed.
func (r *Recorder) FlushSummaries() {
	if r == nil || r.lim == nil {
		return
	}
	// Records still being handed off first, bounded: a stuck emit must not
	// hold the shutdown.
	done := make(chan struct{})
	go func() { r.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(flushWait):
	}
	r.lim.flush()
}

// WithClock returns a copy of the Recorder whose flood limit reads now, with
// no groups of its own yet. It is for tests; the default is time.Now.
func (r *Recorder) WithClock(now func() time.Time) *Recorder {
	if r == nil || r.req == nil {
		return r
	}
	c := *r
	c.lim = newLimiter(now, c.emitSummary)
	return &c
}

// emitSummary writes a summary. It is no request's: no trace, no request, and
// a context of its own.
func (r *Recorder) emitSummary(ev audit.Event) {
	r.req.Emit(context.Background(), ev)
}
