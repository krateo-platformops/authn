package people

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// Deadline is the most a Recorder spends on one event inside a sign-in. A
// sign-in waits for it at worst; the first write is never in a goroutine of
// its own, so a person's sign-in and step-up never race each other.
const Deadline = 2 * time.Second

// warnEvery is how often a failing write is logged: one line a minute, so an
// installation whose CRD is missing (an older authn-crds) isn't flooded.
const warnEvery = time.Minute

// DefaultDelays are the waits before the retries of a failed write: about 5, 15
// and 45 seconds, so a person's object is there within a minute of an outage
// that ends, without a sign-in waiting for it.
var DefaultDelays = []time.Duration{5 * time.Second, 15 * time.Second, 45 * time.Second}

// MaxPending bounds the people with a write waiting to be retried. Beyond it a
// failure is dropped (logged): the leader's reconcile puts it right.
const MaxPending = 1024

// Recorder records what happens to a person's name. Nothing it does may fail or
// delay a sign-in beyond Deadline: a failure is logged, without a name, at most
// once a minute, retried in the background (DefaultDelays) with the newest state
// of that person, and in the end left to the next sign-in and to the leader's
// reconcile. A nil *Recorder records nothing.
type Recorder struct {
	Store Store
	Log   zerolog.Logger
	// IncludeGroups writes status.issuedGroups and issuedGroupsIncomplete (the
	// chart's people.includeGroups). Off, existing values are removed at the next
	// write.
	IncludeGroups bool
	// IncludeAccount writes status.account (the chart's people.includeAccount).
	// Off, an existing value is removed at the next write.
	IncludeAccount bool
	// Now is the clock for the log's rate limit; nil is time.Now.
	Now func() time.Time
	// Delays are the waits before each retry of a failed write; nil is
	// DefaultDelays. After is the wait itself; nil is time.After. Tests set
	// both, to run the retries at once.
	Delays []time.Duration
	After  func(time.Duration) <-chan time.Time

	mu      sync.Mutex
	lastID  uint64
	warned  time.Time
	pending map[string]*pending
	wg      sync.WaitGroup
}

// An event is a change to a person's object, applied to what is there.
type event struct {
	// kind is what the event is: only the newest of each kind matters.
	kind  string
	id    uint64 // set when it is recorded: tells one event from another of its kind
	apply func(cur *Person, retry bool) *Person
	// del is a release: delete the object if Reserved.
	del bool
}

// pending is the retry of one person: the events that failed, one per kind,
// oldest first. A later event of a kind replaces the earlier one, so the retry
// writes the newest state and loses no other field; a release replaces all.
type pending struct {
	events []event
}

func (r *Recorder) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Recorder) active() bool { return r != nil && r.Store != nil }

// warn logs err, once a minute. err names no object and no person.
func (r *Recorder) warn(what string, err error) {
	r.mu.Lock()
	now := r.now()
	skip := !r.warned.IsZero() && now.Sub(r.warned) < warnEvery
	if !skip {
		r.warned = now
	}
	r.mu.Unlock()
	if !skip {
		r.Log.Warn().Err(err).Str("event", what).Msg("person not recorded")
	}
}

// SignedIn records a successful sign-in of a person: Active, with the strategy,
// the principal, when the session credential ends and, with IncludeGroups, the
// groups it was issued with, and, with IncludeAccount, the account claim names
// (AccountOf). arrived is when the sign-in's request arrived: a sign-out that
// came between the sign-in and this record is seen by it. A Blocked object
// keeps its state and its validAfter.
func (r *Recorder) SignedIn(ctx context.Context, username, strategy, principal string, arrived, credentialUntil time.Time, groups []string, claim string) {
	issued, incomplete := IssuedGroups(groups)
	account := AccountOf(claim)
	r.record(ctx, username, event{kind: "sign-in", apply: func(cur *Person, retry bool) *Person {
		next := Person{}
		if cur != nil {
			next = *cur
		}
		if next.State != Blocked {
			next.State = Active
		}
		// A retry runs up to a minute after the sign-in: the person may have
		// signed in again, at another replica, since. It never goes back.
		if retry && cur != nil && cur.CredentialUntil > Stamp(credentialUntil) {
			return changedOrNil(cur, &next)
		}
		next.Strategy, next.Principal = strategy, principal
		next.CredentialUntil = Stamp(credentialUntil)
		next.SignInEnded = endedAt(arrived, next.ValidAfter)
		next.IssuedGroups, next.GroupsIncomplete = issued, incomplete
		next.Account = account
		return &next
	}})
}

// SteppedUp records a step-up: when its credential ends. A person who steps up
// has signed in, so a missing object is created as Active. The groups of a
// step-up are not the session's: they are never recorded.
func (r *Recorder) SteppedUp(ctx context.Context, username, strategy, principal string, stepUpUntil time.Time) {
	r.record(ctx, username, event{kind: "step-up", apply: func(cur *Person, retry bool) *Person {
		next := Person{State: Active, Strategy: strategy, Principal: principal}
		if cur != nil {
			next = *cur
			if next.State == Reserved {
				next.State = Active
			}
			if retry && cur.StepUpUntil > Stamp(stepUpUntil) {
				return changedOrNil(cur, &next)
			}
		}
		next.StepUpUntil = Stamp(stepUpUntil)
		return &next
	}})
}

// Reserved records that a name is held for an identity. It creates the object
// when there is none, and touches one that exists never: a person who has
// signed in is not a reservation again, and a block stays.
func (r *Recorder) Reserved(ctx context.Context, username string) {
	r.record(ctx, username, event{kind: "reserve", apply: func(cur *Person, retry bool) *Person {
		if cur != nil {
			return nil
		}
		return &Person{State: Reserved}
	}})
}

// Released deletes the object of a name that is released, when it is Reserved
// and only then: an active or blocked object is left alone.
func (r *Recorder) Released(ctx context.Context, username string) {
	r.record(ctx, username, event{kind: "release", del: true})
}

// record does one event inside the deadline. A failure is logged and kept for
// the retries; a success drops what waited for the person that it supersedes.
func (r *Recorder) record(ctx context.Context, username string, e event) {
	if !r.active() {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	r.mu.Lock()
	r.lastID++
	e.id = r.lastID
	r.mu.Unlock()
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), Deadline)
	err := r.do(cctx, username, []event{e}, false)
	cancel()
	if err == nil {
		r.settle(username, e)
		return
	}
	r.warn(e.kind, err)
	if errors.Is(err, ErrNameHeld) {
		return // a retry can't change it
	}
	r.enqueue(username, e)
}

// do applies events, in order, in one write.
func (r *Recorder) do(ctx context.Context, username string, events []event, retry bool) error {
	if len(events) == 1 && events[0].del {
		_, err := r.Store.DeleteReserved(ctx, username)
		return err
	}
	err := r.Store.Upsert(ctx, username, func(cur *Person) *Person {
		var next *Person
		if cur != nil {
			c := *cur
			next = &c
		}
		changed := false
		for _, e := range events {
			if e.del {
				continue
			}
			if n := e.apply(next, retry); n != nil {
				next, changed = n, true
			}
		}
		if !changed {
			return nil
		}
		if !r.IncludeGroups {
			next.forgetGroups()
		}
		if !r.IncludeAccount {
			next.Account = Account{}
		}
		next.bare()
		return next
	})
	if errors.Is(err, ErrRetired) {
		return nil // nothing is recorded for a retired username
	}
	return err
}

// changedOrNil is next, or nil when it records nothing more than cur.
func changedOrNil(cur, next *Person) *Person {
	if sameContent(cur, next) {
		return nil
	}
	return next
}

// settle drops what waits for username that e, written after it, supersedes: an
// event of its own kind, and everything for a release; a sign-in also makes a
// waiting reserve pointless. A waiting step-up stays, since a sign-in doesn't
// carry it.
func (r *Recorder) settle(username string, e event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.pending[username]
	if p == nil {
		return
	}
	var keep []event
	for _, w := range p.events {
		switch {
		case e.del, w.kind == e.kind, e.kind == "sign-in" && w.kind == "reserve":
		default:
			keep = append(keep, w)
		}
	}
	p.events = keep
}

// enqueue keeps e for the retries of username and starts them if none is
// running. An older event of the same kind is replaced by it; a release
// replaces all.
func (r *Recorder) enqueue(username string, e event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p, ok := r.pending[username]; ok {
		var keep []event
		for _, w := range p.events {
			if !e.del && !w.del && w.kind != e.kind {
				keep = append(keep, w)
			}
		}
		p.events = append(keep, e)
		return
	}
	if len(r.pending) >= MaxPending {
		r.Log.Warn().Msg("person not recorded: too many writes are waiting for a retry; the reconcile will put it right")
		return
	}
	if r.pending == nil {
		r.pending = map[string]*pending{}
	}
	r.pending[username] = &pending{events: []event{e}}
	r.wg.Add(1)
	go r.retry(username)
}

// retry repeats the failed events of username after each delay, always with
// everything that is waiting for it, and gives up with a log line after the
// last. It runs on its own: no sign-in waits for it.
func (r *Recorder) retry(username string) {
	defer r.wg.Done()
	delays := r.Delays
	if delays == nil {
		delays = DefaultDelays
	}
	after := r.After
	if after == nil {
		after = time.After
	}
	for _, d := range delays {
		<-after(d)
		r.mu.Lock()
		var events []event
		if p := r.pending[username]; p != nil {
			events = append(events, p.events...)
		}
		if len(events) == 0 {
			delete(r.pending, username)
			r.mu.Unlock()
			return // a later event settled it
		}
		r.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), Deadline)
		err := r.do(ctx, username, events, true)
		cancel()
		if err == nil || errors.Is(err, ErrNameHeld) {
			r.mu.Lock()
			// An event that arrived while this ran was not in the write: it
			// stays, and goes at the next delay.
			var rest []event
			if cur := r.pending[username]; cur != nil {
				for _, w := range cur.events {
					if !containsEvent(events, w) {
						rest = append(rest, w)
					}
				}
			}
			if len(rest) == 0 {
				delete(r.pending, username)
				r.mu.Unlock()
				return
			}
			r.pending[username].events = rest
			r.mu.Unlock()
		}
	}
	r.mu.Lock()
	delete(r.pending, username)
	r.mu.Unlock()
	r.Log.Warn().Msg("person not recorded: the retries failed; the next sign-in or the reconcile will put it right")
}

// containsEvent reports whether list holds e.
func containsEvent(list []event, e event) bool {
	for _, w := range list {
		if w.id == e.id {
			return true
		}
	}
	return false
}

// Pending reports how many people have a write waiting to be retried.
func (r *Recorder) Pending() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.pending)
}

// Wait waits for the running retries to finish. For tests.
func (r *Recorder) Wait() {
	if r != nil {
		r.wg.Wait()
	}
}
