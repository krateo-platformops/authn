package sessions

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/plumbing/endpoints"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var (
	// ErrRetired: the username is retired, so it is neither unblocked nor moved.
	ErrRetired = errors.New("the username is retired")
	// ErrNotBlocked: only the username of a blocked person is retired.
	ErrNotBlocked = errors.New("the person is not blocked")
	// ErrNotEndedYet: something issued to the person may still be valid. A
	// NotEndedError says until when, if that is known.
	ErrNotEndedYet = errors.New("what was issued to the person has not ended yet")
	// ErrUnreadable: a stored time can't be read, so nobody can tell what has ended.
	ErrUnreadable = errors.New("a stored time can't be read")
)

// NotEndedError is an ErrNotEndedYet with the moment from which the username
// can be retired.
type NotEndedError struct{ NotBefore time.Time }

func (e *NotEndedError) Error() string { return ErrNotEndedYet.Error() }
func (e *NotEndedError) Unwrap() error { return ErrNotEndedYet }

// RetireRequest retires a username.
type RetireRequest struct {
	Username string
	// Claimant is the identity that held the username.
	Claimant Claimant
	// Longest is how long a token or credential issued to a person lives at most.
	Longest func(ctx context.Context) (time.Duration, error)
}

// RetireResult is what a retire did.
type RetireResult struct {
	// Changed: this call wrote or deleted something.
	Changed bool
	// Retired: the username is, also when what is left of it couldn't be deleted.
	Retired bool
	// UID is the Person object's.
	UID string
	// Claim is the identity on the Secrets found, or the one the Person object
	// says the name is, never just the request's; with an ErrNameClaimed it is the
	// other one's. "" when none says.
	Claim string
	// NoAccount: this call retired the username and found no Secret of it, and no
	// owner on its object, so authn knows no identity that had it. Claim is "" otherwise when it wasn't
	// read, or a Secret doesn't say.
	NoAccount bool
	// SecretsRemoved is how many Secrets this call deleted, SecretsRemaining how
	// many are still there after one that stopped (0 also when they can't be counted).
	SecretsRemoved, SecretsRemaining int
}

// Retire keeps only the name of a blocked person, for good: the Person object
// says when it was retired and nothing else about the person, and the session,
// step-up and delegated Secrets are deleted. From then on nobody gets the
// username.
//
// Everything is checked first, and one doubt means that nothing is written: the
// claims on the Secrets are the claimant's, the person is blocked, and
// everything issued to them has ended, since a deleted Secret no longer says
// which token counts. The object is written, and read back, before the first
// Secret is deleted: at every moment in between something refuses the name. A
// failure after the first write is an ErrPartial, and a repeat finishes it.
func Retire(ctx context.Context, o Options, req RetireRequest) (RetireResult, error) {
	res, err := retire(ctx, o, req)
	if err != nil && res.Retired {
		res.SecretsRemaining = o.retireLeft(ctx, req)
	}
	return res, err
}

func retire(ctx context.Context, o Options, req RetireRequest) (RetireResult, error) {
	var res RetireResult
	if notAPerson(req.Username) {
		return res, ErrNotAPerson
	}
	if o.People == nil {
		return res, ErrPeopleNamespaceNotSet
	}
	// Every name a Secret of the username can have, whichever naming is on now.
	o.Naming = storage.Naming{Exact: true}
	// The Secrets before the object: when another retire has deleted them
	// meanwhile, the object says so.
	found, err := o.retirable(ctx, req)
	for _, f := range found {
		if res.Claim == "" {
			res.Claim = claimOn(f.sec)
		}
	}
	if err != nil {
		return res, err
	}
	owner, err := o.owner(ctx, req.Username, found)
	if err != nil {
		return res, err
	}
	if claim := req.Claimant.claim(); res.Claim == "" && owner.Is(claim) {
		res.Claim = claim
	}
	person, err := o.People.Get(ctx, req.Username)
	switch {
	case err != nil:
		return res, err
	case person == nil:
		return res, ErrNotBlocked
	case person.Username != req.Username:
		return res, people.ErrNameHeld
	}
	res.UID = person.UID
	wrote := false
	if !person.Retired() {
		if person.State != people.Blocked {
			return res, ErrNotBlocked
		}
		if err := o.checkEnded(ctx, req, person, found); err != nil {
			return res, err
		}
		if wrote, err = o.markRetired(ctx, person); err != nil {
			res.Changed = wrote
			return res, partial(err)
		}
		res.Changed = wrote
	}
	res.Retired = true

	var listErr error
	if o.BlockedList != nil {
		listed, err := res.Changed, error(nil)
		if !listed {
			listed, err = o.BlockedList.Has(ctx, req.Username)
			listErr = o.listFailure(err)
		}
		if listed && err == nil {
			listErr = o.follow(ctx, req.Username)
		}
	}
	remove := func(found []owned) error {
		for _, f := range found {
			deleted, err := o.deleteOwned(ctx, f, req)
			if err != nil {
				return err
			}
			if deleted {
				res.Changed = true
				res.SecretsRemoved++
			}
		}
		return nil
	}
	if err := remove(found); err != nil {
		return res, partial(err)
	}
	// A sign-in under way may have stored a Secret since the first look (as in
	// End). It is refused, whatever happens to the Secret.
	again, err := o.retirable(ctx, req)
	if err != nil {
		return res, partial(err)
	}
	for _, f := range again {
		if res.Claim == "" {
			res.Claim = claimOn(f.sec)
		}
	}
	if err := remove(again); err != nil {
		return res, partial(err)
	}
	removed, _, delegatedClaim, err := o.deleteDelegatedIf(ctx, req.Username, func(*corev1.Secret) bool { return true })
	if res.Claim == "" {
		res.Claim = delegatedClaim
	}
	res.SecretsRemoved += removed
	res.Changed = res.Changed || removed > 0
	if err != nil {
		return res, partial(err)
	}
	if listErr != nil {
		return res, partial(listErr)
	}
	res.NoAccount = wrote && len(found) == 0 && len(again) == 0 && res.SecretsRemoved == 0 && res.Claim == ""
	return res, nil
}

// retirable is find, for Secrets that are going to be deleted: each one that
// holds the name has to say whose it is, and one under a name of the username's
// that names nobody at all refuses too. With an ErrNameClaimed it returns the
// Secret that is another's.
func (o Options) retirable(ctx context.Context, req RetireRequest) ([]owned, error) {
	found, err := o.find(ctx, req.Username, &req.Claimant)
	if err != nil {
		return found, err
	}
	for _, f := range found {
		if f.kind != kindStepUp && claimOn(f.sec) == "" {
			return nil, ErrNoIdentity
		}
	}
	for _, n := range o.Naming.SessionNames(req.Username) {
		sec, err := o.Client.CoreV1().Secrets(o.Namespace).Get(ctx, n, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, kerr.Wrap("reading the person's Secret", err)
		}
		if sec.GetAnnotations()[storage.UsernameAnnotation] != "" {
			continue
		}
		crt, err := kube.ParseCertificateBase64(string(sec.Data[storage.ClientCertLabel]))
		if err != nil || crt.Subject.CommonName == "" {
			return nil, ErrNoIdentity
		}
	}
	return found, nil
}

// retireLeft counts the username's Secrets that are still there, 0 when they
// can't all be read: part of the number would be a wrong one.
func (o Options) retireLeft(ctx context.Context, req RetireRequest) int {
	o.Naming = storage.Naming{Exact: true}
	found, err := o.find(ctx, req.Username, nil)
	if err != nil {
		return 0
	}
	left := len(found)
	if err := o.eachDelegated(ctx, req.Username, func(*corev1.Secret) { left++ }); err != nil {
		return 0
	}
	return left
}

// checkEnded is nil when everything issued to the person has ended: the latest
// valid-after plus the longest lifetime, and every end that is recorded, on the
// object and on each Secret, lies in the past. The recorded ones count for what
// was issued while the lifetimes were set longer.
func (o Options) checkEnded(ctx context.Context, req RetireRequest, person *people.Person, found []owned) error {
	if req.Longest == nil {
		return ErrUnreadable
	}
	longest, err := req.Longest(ctx)
	if err != nil {
		return err
	}
	var limit, until time.Time
	bad := false
	later := func(t *time.Time, v string) {
		if v == "" {
			return
		}
		p, err := time.Parse(time.RFC3339, v)
		if err != nil {
			bad = true
			return
		}
		if p.After(*t) {
			*t = p
		}
	}
	later(&limit, person.ValidAfter)
	later(&until, person.CredentialUntil)
	later(&until, person.StepUpUntil)
	each := func(sec *corev1.Secret) {
		later(&limit, sec.GetAnnotations()[endpoints.ValidAfterAnnotation])
		later(&until, sec.GetAnnotations()[storage.NotAfterAnnotation])
		if !storage.HasCredential(sec) {
			return
		}
		crt, err := kube.ParseCertificateBase64(string(sec.Data[storage.ClientCertLabel]))
		if err != nil {
			bad = true
			return
		}
		if crt.NotAfter.After(until) {
			until = crt.NotAfter
		}
	}
	for _, f := range found {
		each(f.sec)
	}
	if err := o.eachDelegated(ctx, req.Username, each); err != nil {
		return err
	}
	if bad {
		return ErrUnreadable
	}
	if limit.IsZero() {
		return ErrNotEndedYet // nothing says since when: another end of the sign-in does
	}
	if limit = limit.Add(longest); limit.After(until) {
		until = limit
	}
	if !o.now().After(until) {
		return &NotEndedError{NotBefore: until.Add(time.Second).Truncate(time.Second).UTC()}
	}
	return nil
}

// markRetired writes the retired object over person, exactly as it was checked,
// and reads it back: a Person kind that doesn't know the field drops it, and
// then no Secret may go. It reports whether this call wrote it.
func (o Options) markRetired(ctx context.Context, person *people.Person) (bool, error) {
	changed := false
	err := o.People.Upsert(ctx, person.Username, func(cur *people.Person) *people.Person {
		if changed = cur == nil || cur.UID != person.UID || cur.ResourceVersion != person.ResourceVersion; changed {
			return nil
		}
		return &people.Person{State: people.Blocked, RetiredAt: people.Stamp(o.now())}
	})
	wrote := err == nil
	if err != nil && !errors.Is(err, people.ErrRetired) { // retired by another call since
		return false, err
	}
	if changed {
		return false, people.ErrChanged
	}
	stored, err := o.People.Get(ctx, person.Username)
	if err != nil {
		return wrote, err
	}
	if !stored.Retired() || stored.State != people.Blocked {
		return wrote, fmt.Errorf("%w: the Person object doesn't say that the username is retired; are the CRDs of this version installed?", ErrUnreadable)
	}
	return wrote, nil
}

// deleteOwned deletes one Secret of the username, with its uid and
// resourceVersion as preconditions. After a conflict it is judged again: one
// that is another's by now is left alone.
func (o Options) deleteOwned(ctx context.Context, f owned, req RetireRequest) (bool, error) {
	sec := f.sec
	for attempt := 0; attempt < attempts; attempt++ {
		uid, rv := sec.UID, sec.ResourceVersion
		err := o.Client.CoreV1().Secrets(o.Namespace).Delete(ctx, f.name, metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &rv}})
		switch {
		case err == nil:
			return true, nil
		case apierrors.IsNotFound(err):
			return false, nil
		case !apierrors.IsConflict(err):
			return false, kerr.Wrap("deleting the person's Secret", err)
		}
		again, err := o.retirable(ctx, req)
		if err != nil {
			return false, err
		}
		sec = nil
		for _, a := range again {
			if a.name == f.name {
				sec = a.sec
			}
		}
		if sec == nil {
			return false, nil
		}
	}
	return false, kerr.Wrap("deleting the person's Secret", apierrors.NewConflict(corev1.Resource("secrets"), f.name, errors.New("kept changing")))
}
