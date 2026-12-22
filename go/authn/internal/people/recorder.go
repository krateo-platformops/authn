package people

import (
	"context"
	"sync"
	"time"

	"github.com/rs/zerolog"
)

// Deadline is the most a Recorder spends on one event, retries included. A sign-in
// waits for it at worst; the write is never in a goroutine of its own, so a
// person's sign-in and step-up never race each other.
const Deadline = 2 * time.Second

// warnEvery is how often a failing write is logged: one line a minute, so an
// installation whose CRD is missing (an older authn-crds) isn't flooded.
const warnEvery = time.Minute

// Recorder records what happens to a person's name. Nothing it does may fail or
// delay a sign-in beyond Deadline: a failure is logged, without a name, at most
// once a minute, and the next sign-in puts the object right. A nil *Recorder
// records nothing.
type Recorder struct {
	Store Store
	Log   zerolog.Logger
	// Now is the clock for the log's rate limit; nil is time.Now.
	Now func() time.Time

	mu     sync.Mutex
	warned time.Time
}

func (r *Recorder) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Recorder) active() bool { return r != nil && r.Store != nil }

// run does one event inside the deadline and logs its failure.
func (r *Recorder) run(ctx context.Context, what string, f func(ctx context.Context) error) {
	if !r.active() {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), Deadline)
	defer cancel()
	if err := f(ctx); err != nil {
		r.warn(what, err)
	}
}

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
// the principal and when the session credential ends. A Blocked object keeps
// its state and its validAfter.
func (r *Recorder) SignedIn(ctx context.Context, username, strategy, principal string, credentialUntil time.Time) {
	r.run(ctx, "sign-in", func(ctx context.Context) error {
		return r.Store.Upsert(ctx, username, func(cur *Person) *Person {
			next := Person{}
			if cur != nil {
				next = *cur
			}
			if next.State != Blocked {
				next.State = Active
			}
			next.Strategy, next.Principal = strategy, principal
			next.CredentialUntil = Stamp(credentialUntil)
			return &next
		})
	})
}

// SteppedUp records a step-up: when its credential ends. A person who steps up
// has signed in, so a missing object is created as Active.
func (r *Recorder) SteppedUp(ctx context.Context, username, strategy, principal string, stepUpUntil time.Time) {
	r.run(ctx, "step-up", func(ctx context.Context) error {
		return r.Store.Upsert(ctx, username, func(cur *Person) *Person {
			next := Person{State: Active, Strategy: strategy, Principal: principal}
			if cur != nil {
				next = *cur
				if next.State == Reserved {
					next.State = Active
				}
			}
			next.StepUpUntil = Stamp(stepUpUntil)
			return &next
		})
	})
}

// Reserved records that a name is held for an identity. It creates the object
// when there is none, and touches one that exists never: a person who has
// signed in is not a reservation again, and a block stays.
func (r *Recorder) Reserved(ctx context.Context, username string) {
	r.run(ctx, "reserve", func(ctx context.Context) error {
		return r.Store.Upsert(ctx, username, func(cur *Person) *Person {
			if cur != nil {
				return nil
			}
			return &Person{State: Reserved}
		})
	})
}

// Released deletes the object of a name that is released, when it is Reserved
// and only then: an active or blocked object is left alone.
func (r *Recorder) Released(ctx context.Context, username string) {
	r.run(ctx, "release", func(ctx context.Context) error {
		_, err := r.Store.DeleteReserved(ctx, username)
		return err
	})
}
