package sessions

import (
	"context"
	"errors"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/krateo-platformops/plumbing/usernames"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The refusals of a move. Each one alone means that nothing was written; with
// ErrPartial something was.
var (
	// ErrNameReserved: the username is one no identity source may take.
	ErrNameReserved = errors.New("the username is reserved")
	// ErrNameNotIssued: with exact names, authn issues the username in no form,
	// so the new identity could never sign in under it.
	ErrNameNotIssued = errors.New("the username can't be issued in this form")
	// ErrNotHeld: nobody has signed in under the username, or it is only reserved.
	ErrNotHeld = errors.New("nobody holds the username")
	// ErrNoIdentity: a Secret of the username is from before identities were
	// recorded, so nothing says whose it is.
	ErrNoIdentity = errors.New("no identity is recorded for the username")
	// ErrNotFrom: the identity recorded isn't the one the request says.
	ErrNotFrom = errors.New("the username belongs to another identity than the one given")
	// ErrBlocked: the person is blocked, and a move never lifts a block.
	ErrBlocked = errors.New("the person is blocked")
)

// MoveRequest moves a username from the identity that holds it to another one
// of the same person.
type MoveRequest struct {
	Username string
	From, To Claimant
	// DryRun makes every check and writes nothing.
	DryRun bool
}

// MoveResult is what a move found and did.
type MoveResult struct {
	// Moved: this call moved the username. False with no error is a repeat: the
	// username was To's already.
	Moved bool
	// Changed: this call wrote or deleted something, a repeat that finished an
	// earlier call included.
	Changed bool
	// SignInOpen: a credential of a sign-in was still stored.
	SignInOpen bool
	// Held is the claim found on the username's session Secrets that isn't To's,
	// "" when there is none: who authn says held the name, never what was typed.
	// Without a session Secret it is From's when the Person object says so.
	Held string

	// CredentialsRemoved is how many credentials were taken out or deleted.
	CredentialsRemoved int
	// CredentialsRemaining is how many are still there after a call that stopped,
	// read again then; 0 also when they couldn't be counted, so 0 says nothing.
	CredentialsRemaining int
}

func (c Claimant) claim() string { return storage.EncodeClaim(c.Strategy, c.Issuer, c.Subject) }

func claimOn(sec *corev1.Secret) string { return sec.GetAnnotations()[storage.ClaimAnnotation] }

// Move gives username to another identity, and ends every sign-in of the one
// that held it.
//
// The claim on the username's session Secrets decides who may sign in. Each one
// is changed in one update that names the resourceVersion read: the new claim,
// a valid-after, and the credential out. While one Secret has the new claim and
// another the old, the name guard refuses both identities. The step-up Secret and
// the delegated ones come after that: their tokens count for nothing once
// valid-after is written.
//
// The field of the Person object that says whose the name is comes last: until
// then the Secrets decide. A username without a session Secret that its object says
// is From's is moved on the object alone (Options.Owners).
//
// The first failure stops it, so that two different moves at the same time can't
// each win a Secret: they begin with the same one. A failure after the first
// write is an ErrPartial, and the same request again finishes the job. It
// touches only what isn't To's or was issued before valid-after, so it never
// ends a sign-in To has made since.
func Move(ctx context.Context, o Options, req MoveRequest) (MoveResult, error) {
	var res MoveResult
	found, owner, err := o.checkMove(ctx, req, &res)
	if err != nil || req.DryRun {
		return res, err
	}
	var limit time.Time
	if owner.Known() {
		if limit, err = o.limitOnPerson(ctx, req, owner); err != nil {
			return res, err
		}
		res.Changed = !owner.Is(req.To.claim()) // valid-after is written
	}
	// begun is the error of a call that stopped: an ErrPartial once it has written.
	begun := func(err error) error {
		if !res.Changed {
			return err
		}
		res.CredentialsRemaining = o.moveLeft(ctx, req, limit)
		return partial(err)
	}
	moveAll := func(found []owned) error {
		for _, stepUp := range []bool{false, true} {
			for _, f := range found {
				if (f.kind == kindStepUp) != stepUp {
					continue
				}
				after, err := o.moveOne(ctx, f, req, limit, &res)
				if err != nil {
					return err
				}
				if !stepUp && after.After(limit) {
					limit = after
				}
			}
		}
		return nil
	}
	if err := moveAll(found); err != nil {
		return res, begun(err)
	}
	// A sign-in under way may have created a Secret that wasn't there at the
	// first look (as in End).
	again, err := o.find(ctx, req.Username, nil)
	if err != nil {
		return res, begun(err)
	}
	if err := moveAll(again); err != nil {
		return res, begun(err)
	}

	removed, _, _, err := o.deleteDelegatedIf(ctx, req.Username, func(sec *corev1.Secret) bool { return oldDelegated(sec, req, limit) })
	res.CredentialsRemoved += removed
	res.Changed = res.Changed || removed > 0
	if err != nil {
		return res, begun(err)
	}
	validAfter := ""
	if o.People != nil && !limit.IsZero() {
		validAfter = endpoints.FormatValidAfter(limit)
		err := people.NoteValidAfter(ctx, o.People, req.Username, validAfter, o.signInEnded(ctx, req.Username, validAfter))
		if err != nil && !errors.Is(err, people.ErrKindMissing) {
			return res, begun(err)
		}
	}
	if o.People != nil {
		noted, err := people.NoteOwner(ctx, o.People, req.Username, req.To.claim(), validAfter, o.Owners != nil,
			func(cur *people.Person) error { return o.moved(ctx, req, cur) })
		if err != nil && !(o.Owners == nil && errors.Is(err, people.ErrKindMissing)) {
			return res, begun(err)
		}
		res.Changed = res.Changed || noted
		res.Moved = res.Moved || noted && owner.Is(req.From.claim())
	}
	return res, nil
}

// limitOnPerson is the valid-after of a move without a session Secret. What From
// was given ends first: the object gets it before anything says that the name is
// To's. One that is To's already keeps what it has.
func (o Options) limitOnPerson(ctx context.Context, req MoveRequest, owner storage.Owner) (time.Time, error) {
	validAfter := owner.ValidAfter
	if !owner.Is(req.To.claim()) {
		validAfter = o.limit(time.Time{})
		if err := people.NoteValidAfter(ctx, o.People, req.Username, validAfter, true); err != nil {
			return time.Time{}, err
		}
	}
	if validAfter == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, validAfter)
}

// moved is nil when the username is To's, so that the object may say it: each of
// its session Secrets does, or, without any, the object cur still says From.
func (o Options) moved(ctx context.Context, req MoveRequest, cur *people.Person) error {
	found, err := o.find(ctx, req.Username, nil)
	if err != nil {
		return err
	}
	secrets := false
	for _, f := range found {
		if f.kind == kindStepUp {
			continue
		}
		secrets = true
		if !storage.SameClaim(claimOn(f.sec), req.To.claim()) {
			return people.ErrChanged
		}
	}
	if !secrets && (cur == nil || cur.OwnerHash != storage.OwnerHash(req.Username, req.From.claim())) {
		return people.ErrChanged
	}
	return nil
}

// oldDelegated reports whether a delegated Secret of the username was issued to
// another identity than To, or before limit (zero: not known).
func oldDelegated(sec *corev1.Secret, req MoveRequest, limit time.Time) bool {
	if c := claimOn(sec); c != "" && !storage.SameClaim(c, req.To.claim()) {
		return true
	}
	return !limit.IsZero() && !issuedAtOrAfter(sec, limit)
}

// moveLeft counts the credentials a move that stopped still has to end, 0
// when they can't all be read: part of the number would be a wrong one.
func (o Options) moveLeft(ctx context.Context, req MoveRequest, limit time.Time) int {
	found, err := o.find(ctx, req.Username, nil)
	if err != nil {
		return 0
	}
	left := 0
	for _, f := range found {
		if storage.HasCredential(f.sec) && !storage.SameClaim(claimOn(f.sec), req.To.claim()) {
			left++
		}
	}
	err = o.eachDelegated(ctx, req.Username, func(sec *corev1.Secret) {
		if oldDelegated(sec, req, limit) {
			left++
		}
	})
	if err != nil {
		return 0
	}
	return left
}

// checkMove makes every check a move makes before its first write, and returns
// the username's Secrets, and, when none of them is a session's or a reservation,
// the owner its Person object says.
func (o Options) checkMove(ctx context.Context, req MoveRequest, res *MoveResult) ([]owned, storage.Owner, error) {
	var owner storage.Owner
	switch {
	case notAPerson(req.Username):
		return nil, owner, ErrNotAPerson
	case usernames.Reserved(req.Username):
		return nil, owner, ErrNameReserved
	case !o.Naming.Issuable(req.Username):
		return nil, owner, ErrNameNotIssued
	}
	found, err := o.find(ctx, req.Username, nil)
	if err != nil {
		return nil, owner, err
	}
	to := req.To.claim()
	signedIn, blocked := false, false
	for _, f := range found {
		blocked = blocked || f.sec.GetAnnotations()[storage.BlockedAnnotation] != ""
		if f.kind == kindStepUp {
			continue
		}
		signedIn = signedIn || f.kind == kindSession
		res.SignInOpen = res.SignInOpen || storage.HasCredential(f.sec)
		if c := claimOn(f.sec); res.Held == "" && !storage.SameClaim(c, to) {
			res.Held = c
		}
	}
	if !signedIn {
		if owner, err = o.owner(ctx, req.Username, found); err != nil {
			return nil, owner, err
		}
		switch {
		case !owner.Known(), !owner.SignedIn:
			return nil, owner, ErrNotHeld
		case owner.Is(req.From.claim()):
			res.Held = req.From.claim()
		case !owner.Is(to):
			return nil, owner, ErrNotFrom
		}
	}
	for _, f := range found {
		if f.kind == kindStepUp {
			continue
		}
		if err := movable(f.sec, req); err != nil {
			if errors.Is(err, ErrNoIdentity) {
				res.Held = "" // whose the name is isn't known, whatever another Secret says
			}
			return nil, owner, err
		}
	}
	if !blocked && o.People != nil {
		p, err := o.People.Get(ctx, req.Username)
		if err != nil && !errors.Is(err, people.ErrKindMissing) {
			return nil, owner, err
		}
		blocked = p != nil && p.State == people.Blocked
	}
	if blocked {
		return nil, owner, ErrBlocked
	}
	return found, owner, nil
}

// movable is nil for a session Secret whose claim is From's, or To's already.
func movable(sec *corev1.Secret, req MoveRequest) error {
	switch c := claimOn(sec); {
	case c == "":
		return ErrNoIdentity
	case !storage.SameClaim(c, req.From.claim()) && !storage.SameClaim(c, req.To.claim()):
		return ErrNotFrom
	}
	return nil
}

// moveOne moves one Secret: the claim, valid-after and the strip in one update,
// with everything judged again on the Secret as read, also after a conflict. A
// Secret that is To's already is left as it is. It returns the Secret's
// valid-after, the zero time for none.
//
// A step-up Secret is the username's, whichever identity it names: the session
// Secrets say who holds the name. limit is their valid-after.
func (o Options) moveOne(ctx context.Context, f owned, req MoveRequest, limit time.Time, res *MoveResult) (time.Time, error) {
	to := req.To.claim()
	for attempt := 0; attempt < attempts; attempt++ {
		sec, err := o.Client.CoreV1().Secrets(o.Namespace).Get(ctx, f.name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			if f.kind == kindStepUp {
				return time.Time{}, nil
			}
			return time.Time{}, ErrNotHeld
		}
		if err != nil {
			return time.Time{}, kerr.Wrap("reading the person's Secret", err)
		}
		if !o.Naming.Owns(sec, req.Username) {
			if f.kind == kindStepUp {
				return time.Time{}, nil // another's by now: left alone
			}
			return time.Time{}, ErrNotHeld
		}
		if sec.GetAnnotations()[storage.BlockedAnnotation] != "" {
			return time.Time{}, ErrBlocked
		}
		if storage.SameClaim(claimOn(sec), to) {
			return validAfterOn(sec), nil
		}
		if f.kind != kindStepUp {
			if err := movable(sec, req); err != nil {
				return time.Time{}, err
			}
		}

		next, stripped := sec.DeepCopy(), storage.HasCredential(sec)
		if next.Annotations == nil {
			next.Annotations = map[string]string{}
		}
		if stripped {
			next = storage.StripCredential(next, o.now())
		}
		// Without the certificate only this says whose the Secret is.
		next.Annotations[storage.UsernameAnnotation] = req.Username
		next.Annotations[storage.ClaimAnnotation] = to
		if !isReservationLike(sec) {
			after := o.limit(time.Time{})
			if f.kind == kindStepUp && !limit.IsZero() {
				after = endpoints.FormatValidAfter(limit)
			}
			if later, lerr := endpoints.LaterValidAfter(next.Annotations[endpoints.ValidAfterAnnotation], after); lerr == nil {
				after = later
			}
			next.Annotations[endpoints.ValidAfterAnnotation] = after
			// The last sign-in was the other account's: the next answer must not
			// call it this one's (previousLogin).
			delete(next.Annotations, storage.IssuedAtAnnotation)
		}
		next.ResourceVersion = sec.ResourceVersion
		_, err = o.Client.CoreV1().Secrets(o.Namespace).Update(ctx, next, metav1.UpdateOptions{})
		if apierrors.IsConflict(err) {
			continue
		}
		if err != nil {
			return time.Time{}, kerr.Wrap("moving the person's Secret", err)
		}
		res.Changed = true
		if f.kind == kindSession {
			res.Moved = true
		}
		if stripped {
			res.CredentialsRemoved++
		}
		return validAfterOn(next), nil
	}
	return time.Time{}, kerr.Wrap("moving the person's Secret", apierrors.NewConflict(corev1.Resource("secrets"), f.name, errors.New("kept changing")))
}

// validAfterOn is sec's valid-after, the zero time for none or one that can't be
// read.
func validAfterOn(sec *corev1.Secret) time.Time {
	return latestLimit([]owned{{sec: sec}})
}
