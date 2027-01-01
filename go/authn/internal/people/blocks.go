package people

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
)

// ReadDeadline bounds one read of a person's object at a sign-in, which is
// retried once: a person's block is looked up before and after a credential is
// written, and a sign-in that can't tell fails (authn#260).
const ReadDeadline = 2 * time.Second

// Blocker answers whether a name is blocked, for the sign-in. It reads the
// Person object; a missing object, or a Person kind that isn't installed,
// means nobody is blocked (the second is logged, once a minute). A read that
// fails twice is an error: the sign-in is refused rather than let through.
// A nil *Blocker blocks nobody.
type Blocker struct {
	Store Store
	Log   zerolog.Logger
	// Now is the clock of the log's rate limit; nil is time.Now.
	Now func() time.Time

	mu     sync.Mutex
	warned time.Time
}

// Blocked reports whether username's object is Blocked. A retired one is.
func (b *Blocker) Blocked(ctx context.Context, username string) (bool, error) {
	blocked, _, err := b.State(ctx, username)
	return blocked, err
}

// Retired reports whether username is retired. It is asked for every kind of
// identity, a service's too: nobody gets a retired name.
func (b *Blocker) Retired(ctx context.Context, username string) (bool, error) {
	_, retired, err := b.State(ctx, username)
	return retired, err
}

// State reports both in one read.
func (b *Blocker) State(ctx context.Context, username string) (blocked, retired bool, err error) {
	if b == nil || b.Store == nil {
		return false, false, nil
	}
	for attempt := 0; attempt < 2; attempt++ {
		cctx, cancel := context.WithTimeout(ctx, ReadDeadline)
		var p *Person
		p, err = b.Store.Get(cctx, username)
		cancel()
		switch {
		case err == nil:
			return p.Retired() || p != nil && p.State == Blocked, p.Retired(), nil
		case errors.Is(err, ErrKindMissing):
			b.warnKindMissing()
			return false, false, nil
		case errors.Is(err, ErrNameHeld):
			return false, false, nil
		case ctx.Err() != nil:
			return false, false, err
		}
	}
	return false, false, err
}

func (b *Blocker) warnKindMissing() {
	now := time.Now
	if b.Now != nil {
		now = b.Now
	}
	b.mu.Lock()
	t := now()
	skip := !b.warned.IsZero() && t.Sub(b.warned) < warnEvery
	if !skip {
		b.warned = t
	}
	b.mu.Unlock()
	if !skip {
		b.Log.Warn().Msg("people: the Person kind is not installed, so nobody is blocked; install authn-crds")
	}
}

// Block makes username's object Blocked, creating it when there is none (also
// for a name nobody has used), and records validAfter on it (never moving it
// back). It reports whether anything changed, and whether the object was Blocked
// already, both of the write that counted: of two calls at once one blocks.
func Block(ctx context.Context, s Store, username, validAfter string) (changed, already bool, err error) {
	err = s.Upsert(ctx, username, func(cur *Person) *Person {
		already = cur != nil && cur.State == Blocked
		next := Person{State: Blocked, ValidAfter: validAfter}
		if cur != nil {
			next = *cur
			next.State = Blocked
			next.bare()
			next.ValidAfter = laterOf(cur.ValidAfter, validAfter)
			if cur.State != Reserved && cur.Strategy != "" {
				next.SignInEnded = EndedYes
			}
			if sameContent(cur, &next) {
				return nil
			}
		}
		changed = true
		return &next
	})
	if errors.Is(err, ErrRetired) {
		return false, true, nil // a retired username is Blocked
	}
	return changed, already, err
}

// Unblock lifts username's block, or is ErrRetired: a retired username stays
// blocked. It restores nothing: the object becomes
// Active when a session Secret with a strategy exists (hasSession), Reserved
// when only a reservation does (hasReservation), and when neither does the
// object is made Reserved and then deleted, the one deletion authn's policy
// allows; if that second step fails the reconcile removes the Reserved object
// whose reservation is gone. It reports whether the person was blocked.
func Unblock(ctx context.Context, s Store, username string, hasSession, hasReservation bool) (bool, error) {
	changed := false
	err := s.Upsert(ctx, username, func(cur *Person) *Person {
		if cur == nil || cur.State != Blocked {
			return nil
		}
		next := *cur
		next.bare() // an object from an older version can still have them
		switch {
		case hasSession:
			next.State = Active
		default:
			next.State = Reserved
		}
		changed = true
		return &next
	})
	if err != nil || !changed || hasSession || hasReservation {
		return changed, err
	}
	if _, err := s.DeleteReserved(ctx, username); err != nil {
		return true, err
	}
	return true, nil
}

// NoteValidAfter records validAfter on username's object when there is one,
// moving it forward only, and, with ended, that the last sign-in was ended.
// Without ended that is left to the reconcile, which knows when the last sign-in
// was. A missing object is left missing: nothing is written ahead of the person.
// So is a retired one.
func NoteValidAfter(ctx context.Context, s Store, username, validAfter string, ended bool) error {
	err := s.Upsert(ctx, username, func(cur *Person) *Person {
		if cur == nil {
			return nil
		}
		next := *cur
		next.ValidAfter = laterOf(cur.ValidAfter, validAfter)
		if ended && cur.State != Reserved {
			next.SignInEnded = EndedYes
		}
		if sameContent(cur, &next) {
			return nil
		}
		return &next
	})
	if errors.Is(err, ErrRetired) {
		return nil
	}
	return err
}

// laterOf is the later of two valid-after values, "" for none; one that can't
// be parsed is dropped.
func laterOf(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	if later, err := endpoints.LaterValidAfter(a, b); err == nil {
		return later
	}
	return a
}
