// Package sessions ends a person's sign-in, blocks the person, and lifts the
// block (authn#260): the operations behind POST /sessions/end and POST
// /sessions/unblock.
//
// A person's credential lives in Secrets: the session Secret under each of its
// names (exact and legacy), the step-up Secret, and the delegated Secrets
// issued for it. "End" makes a token or sign-in issued before a moment count
// for nothing (the annotation endpoints.ValidAfterAnnotation, kept at every
// write of the Secret), takes the credential out of the Secrets (the one strip,
// storage.StripCredential), deletes the delegated Secrets, and, with block,
// records the block in both of its homes: the Person object and the
// annotation storage.BlockedAnnotation on the Secrets. Every step is
// repeatable: a failure part of the way is answered as such, and a repeat
// finishes the job.
package sessions

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

var (
	// ErrNotAPerson: the username is not a person's (a reserved prefix) or one
	// of its Secrets belongs to a service identity.
	ErrNotAPerson = errors.New("the username is not a person's")
	// ErrOriginUnknown is an ErrNotAPerson: the strategy on one of its Secrets is
	// storage.StrategyUnknown, so nothing says that it is a person's.
	ErrOriginUnknown = fmt.Errorf("%w: a stored sign-in doesn't say how it was made", ErrNotAPerson)
	// ErrNameClaimed: a Secret of the username carries another identity's claim
	// than the claimant's, or, with no session Secret, its Person object says that
	// it is another's. Nothing was written.
	ErrNameClaimed = errors.New("the username is claimed by another identity")
	// ErrPeopleNamespaceNotSet: a block was asked for a person who has no Secret
	// while people.namespace is not set: nowhere to record it. Nothing was written.
	ErrPeopleNamespaceNotSet = errors.New("people.namespace is not set, and the person has no Secret to carry the block")
	// ErrBeforeTooFar: before is more than a minute ahead of authn's clock.
	ErrBeforeTooFar = errors.New(`"before" is more than a minute in the future`)
	// ErrPartial: a step failed after the first: what was done stays, and a repeat finishes.
	ErrPartial = errors.New("the request was only partly completed: repeat it")
)

// MaxBeforeAhead is how far ahead of authn's clock "before" may be.
const MaxBeforeAhead = time.Minute

const attempts = 4

// settle is how far ahead of the clock valid-after is set, before it is rounded
// up. A token is signed a moment after its last check (the credential is stored
// and read back in between), so one signed just after the write below still
// belongs to what is being ended, and its iat must be older than the limit. A
// person who signs in again within it is asked to sign in once more.
const settle = time.Second

// Options are what the operations read and write.
type Options struct {
	Client kubernetes.Interface
	// Namespace is the operator namespace: where session, step-up and delegated
	// Secrets live.
	Namespace string
	Naming    storage.Naming
	// People records the block on the Person object; nil when people.namespace is empty.
	People people.Store
	// BlockedList is the list of blocked people; nil when it is off. Not without People.
	BlockedList *people.BlockedList
	// Owners reads whose a username without a session Secret is, from its Person
	// object; nil when people.keepOwner is off. Not without People.
	Owners storage.OwnerReader
	Log    zerolog.Logger
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// PageSize is the Secret list's page for the delegated Secrets; 0 is 500.
	PageSize int64
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// limit is the valid-after to write now: before when it is set, else settle
// from now.
func (o Options) limit(before time.Time) string {
	if !before.IsZero() {
		return endpoints.FormatValidAfter(before)
	}
	return endpoints.FormatValidAfter(o.now().Add(settle))
}

// Claimant is who a request says the username belongs to; all three fields.
type Claimant struct {
	Strategy storage.Strategy
	Issuer   string
	Subject  string
}

// EndRequest is a request to end a person's sign-in.
type EndRequest struct {
	Username string
	Claimant *Claimant
	Block    bool
	// Before, when set, ends only what was issued before it: a credential
	// issued at or after it is kept (valid-after is Before all the same, and
	// never moves back). With Block it is not used: a block ends everything
	// issued until now, or a consumer that reads only valid-after would go on
	// serving a blocked person.
	Before time.Time
}

// EndResult is what an end did. The counts are for the audit record.
type EndResult struct {
	// Ended: a sign-in of the person was found and ended.
	Ended bool
	// Blocked: the block is recorded (the request asked for it).
	Blocked bool
	// AlreadyBlocked: the person was blocked before this call. Only with Blocked.
	AlreadyBlocked bool
	// Held: the name is still held by a reservation.
	Held bool

	// CredentialsRemoved is how many credentials were taken out or deleted.
	CredentialsRemoved int
	// CredentialsRemaining is how many could not be: only with an error.
	CredentialsRemaining int
	// Claim is the identity on the Secrets found, "" when none says.
	Claim string
	// IssuedBefore is the moment before which nothing counts.
	IssuedBefore time.Time
}

// owned is a Secret of the username, as read.
type owned struct {
	name    string
	sec     *corev1.Secret
	kind    kind
	claimOK bool
}

type kind int

const (
	kindSession kind = iota
	kindStepUp
	kindReservation
)

// notAPerson reports whether username can't be a person's.
func notAPerson(username string) bool {
	if username == "" {
		return true
	}
	for _, p := range userinfo.ReservedUsernamePrefixes {
		if strings.HasPrefix(username, p) {
			return true
		}
	}
	return strings.HasPrefix(username, "system:")
}

// isReservationLike reports whether sec only holds the name. One whose credential
// was taken out is a sign-in's, also when it never recorded a strategy.
func isReservationLike(sec *corev1.Secret) bool {
	a := sec.GetAnnotations()
	if _, stripped := a[storage.CredentialStrippedAtAnnotation]; stripped {
		return false
	}
	return a[storage.StrategyAnnotation] == "" && a[storage.ClaimAnnotation] != "" && !storage.HasCredential(sec)
}

// find reads the Secrets of username's: under every session name, the step-up
// names. A Secret counts only if the username annotation or the certificate's
// CommonName is exactly the username (storage.Naming.Owns), and, with a
// claimant, its claim is the claimant's. A Secret that can't be told is left
// alone. A person-strategy check refuses a service identity's. With an
// ErrNameClaimed it returns the Secret that isn't the claimant's, if it is a
// Secret that says so (owner).
func (o Options) find(ctx context.Context, username string, who *Claimant) ([]owned, error) {
	if notAPerson(username) {
		return nil, ErrNotAPerson
	}
	var names []string
	seen := map[string]bool{}
	add := func(n string) {
		if !seen[n] {
			seen[n] = true
			names = append(names, n)
		}
	}
	for _, n := range o.Naming.SessionNames(username) {
		add(n)
	}
	add(o.Naming.StepUpName(username))
	add(storage.StepUpSecretName(username))

	var out []owned
	for _, n := range names {
		sec, err := o.Client.CoreV1().Secrets(o.Namespace).Get(ctx, n, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return nil, kerr.Wrap("reading the person's Secret", err)
		}
		if !o.Naming.Owns(sec, username) {
			continue
		}
		if have := sec.GetAnnotations()[storage.ClaimAnnotation]; who != nil && have != "" &&
			!storage.SameClaim(have, storage.EncodeClaim(who.Strategy, who.Issuer, who.Subject)) {
			return []owned{{name: n, sec: sec}}, ErrNameClaimed
		}
		// A Secret from before claims says at least which way of signing in
		// wrote it: another than the claimant's is another identity.
		if s := storage.Strategy(sec.GetAnnotations()[storage.StrategyAnnotation]); who != nil && s != "" && s != storage.StrategyUnknown && s != who.Strategy &&
			sec.GetAnnotations()[storage.ClaimAnnotation] == "" {
			return []owned{{name: n, sec: sec}}, ErrNameClaimed
		}
		k := kindSession
		switch {
		case storage.IsStepUpSecretName(n):
			k = kindStepUp
		case isReservationLike(sec):
			k = kindReservation
		}
		if s := storage.Strategy(sec.GetAnnotations()[storage.StrategyAnnotation]); k != kindReservation && s != "" {
			if s == storage.StrategyUnknown {
				return nil, ErrOriginUnknown
			}
			if p, ok := storage.PrincipalFor(s, ""); !ok || p != "human" {
				return nil, ErrNotAPerson
			}
		}
		out = append(out, owned{name: n, sec: sec, kind: k})
	}
	if who != nil {
		owner, err := o.owner(ctx, username, out)
		if err != nil {
			return nil, err
		}
		if owner.Known() && !owner.Is(who.claim()) {
			return nil, ErrNameClaimed
		}
	}
	return out, nil
}

// owner is whose username is when none of found, its Secrets, is a session's or a
// reservation: what its Person object says (storage.OwnerWithout).
func (o Options) owner(ctx context.Context, username string, found []owned) (storage.Owner, error) {
	var secs []*corev1.Secret
	for _, f := range found {
		if f.kind != kindStepUp {
			secs = append(secs, f.sec)
		}
	}
	return storage.OwnerWithout(ctx, o.Owners, username, secs...)
}

// End ends username's sign-in.
func End(ctx context.Context, o Options, req EndRequest) (EndResult, error) {
	var res EndResult
	now := o.now()
	if !req.Before.IsZero() && req.Before.After(now.Add(MaxBeforeAhead)) {
		return res, ErrBeforeTooFar
	}
	if req.Block {
		req.Before = time.Time{}
	}
	found, err := o.find(ctx, req.Username, req.Claimant)
	if err != nil {
		return res, err
	}
	if req.Block && o.People == nil && len(found) == 0 {
		return res, ErrPeopleNamespaceNotSet
	}
	// Taken anew at every write: a slow or repeated one must not write a limit
	// that a token signed meanwhile has passed.
	validAfter := ""
	limit := func() string {
		validAfter = o.limit(req.Before)
		if t, err := time.Parse(time.RFC3339, validAfter); err == nil {
			res.IssuedBefore = t
		}
		return validAfter
	}
	limit()
	res.Blocked = req.Block
	blockedAt := now.UTC().Format(time.RFC3339)

	// The block first: from here a sign-in is refused, so the work below only
	// has to catch up with what is already stored. A list that can't be written
	// doesn't keep the sign-in from being ended: it fails the call at the end.
	// Of two calls at the same moment one is the first: the object's write says
	// which, or, without people.namespace, the first Secret's. The marks found
	// count as well: they were read before either write.
	for _, f := range found {
		res.AlreadyBlocked = res.AlreadyBlocked || req.Block && f.sec.GetAnnotations()[storage.BlockedAnnotation] != ""
	}
	var listErr error
	if req.Block && o.People != nil {
		_, already, err := people.Block(ctx, o.People, req.Username, validAfter)
		if err != nil {
			return res, partial(err)
		}
		res.AlreadyBlocked = res.AlreadyBlocked || already
		listErr = o.follow(ctx, req.Username)
	}

	var failure error
	did := map[string]bool{}
	endAll := func(found []owned) {
		for _, f := range found {
			if did[f.name] {
				continue
			}
			did[f.name] = true
			if res.Claim == "" {
				res.Claim = f.sec.GetAnnotations()[storage.ClaimAnnotation]
			}
			stripped, marked, err := o.endOne(ctx, f, req, limit, blockedAt, now)
			if marked && o.People == nil && len(did) == 1 {
				res.AlreadyBlocked = true
			}
			if err != nil {
				failure = err
				if storage.HasCredential(f.sec) {
					res.CredentialsRemaining++
				}
				continue
			}
			if f.kind == kindReservation {
				res.Held = true
				continue
			}
			res.Ended = true
			if stripped {
				res.CredentialsRemoved++
			}
		}
	}
	endAll(found)
	// A sign-in under way may have created a Secret that wasn't there at the
	// first look (the person's first one, or the first under the exact name),
	// having read no limit: look once more, and end what is new.
	again, err := o.find(ctx, req.Username, req.Claimant)
	if err != nil {
		return res, partial(err)
	}
	endAll(again)
	removed, remaining, claim, derr := o.deleteDelegated(ctx, req.Username, req.Before)
	if derr != nil {
		failure = derr
	}
	res.CredentialsRemaining += remaining
	if res.Claim == "" {
		res.Claim = claim
	}
	if removed > 0 {
		res.Ended = true
		res.CredentialsRemoved += removed
	}
	if failure != nil {
		return res, partial(failure)
	}
	if listErr != nil {
		return res, partial(listErr)
	}
	if !req.Block && o.People != nil {
		// A person without an object stays without one: nothing ahead of the person.
		if err := people.NoteValidAfter(ctx, o.People, req.Username, validAfter, o.signInEnded(ctx, req.Username, validAfter)); err != nil {
			return res, partial(err)
		}
	}
	return res, nil
}

// signInEnded: no session Secret of username holds a sign-in from validAfter or
// later. With a before the last sign-in can be a newer one, which goes on, and so
// can one made while the call ran. A read that fails says ended: a reader then
// does nothing for the person until the reconcile has corrected it.
func (o Options) signInEnded(ctx context.Context, username, validAfter string) bool {
	limit, err := time.Parse(time.RFC3339, validAfter)
	if err != nil {
		return true
	}
	found, err := o.find(ctx, username, nil)
	if err != nil {
		return true
	}
	for _, f := range found {
		if f.kind == kindSession && issuedAtOrAfter(f.sec, limit) {
			return false
		}
	}
	return true
}

func partial(err error) error { return fmt.Errorf("%w: %w", ErrPartial, err) }

// follow makes the list of blocked people say what username's Person says.
func (o Options) follow(ctx context.Context, username string) error {
	if o.BlockedList == nil {
		return nil
	}
	return o.listFailure(o.BlockedList.Follow(ctx, username, o.now()))
}

// listFailure is err when the list is needed. Else it is logged, and the
// leader's next comparison puts the list right.
func (o Options) listFailure(err error) error {
	if err == nil || o.BlockedList.Mode == people.ListRefuse {
		return err
	}
	o.Log.Warn().Err(err).Msg("the list of blocked people doesn't follow this call; the leader's next comparison tries again")
	return nil
}

// endOne is one Secret's end: valid-after, the block's annotation, the strip,
// in one update that names the resourceVersion read, read again after a
// conflict. A reservation takes only the block. marked is whether the block was on
// the Secret already.
func (o Options) endOne(ctx context.Context, f owned, req EndRequest, limit func() string, blockedAt string, now time.Time) (stripped, marked bool, err error) {
	for attempt := 0; attempt < attempts; attempt++ {
		sec, gerr := o.Client.CoreV1().Secrets(o.Namespace).Get(ctx, f.name, metav1.GetOptions{})
		if apierrors.IsNotFound(gerr) {
			return false, false, nil
		}
		if gerr != nil {
			return false, false, kerr.Wrap("reading the person's Secret", gerr)
		}
		if !o.Naming.Owns(sec, req.Username) {
			return false, false, nil // another's by now: left alone
		}
		c := sec.DeepCopy()
		if c.Annotations == nil {
			c.Annotations = map[string]string{}
		}
		changed := false
		marked = req.Block && c.Annotations[storage.BlockedAnnotation] != ""
		set := func(k, v string) {
			if c.Annotations[k] != v {
				c.Annotations[k] = v
				changed = true
			}
		}
		if req.Block && !marked {
			set(storage.BlockedAnnotation, blockedAt)
		}
		if f.kind != kindReservation {
			validAfter := limit()
			if later, lerr := endpoints.LaterValidAfter(c.Annotations[endpoints.ValidAfterAnnotation], validAfter); lerr == nil {
				set(endpoints.ValidAfterAnnotation, later)
			} else {
				set(endpoints.ValidAfterAnnotation, validAfter)
			}
			if storage.HasCredential(c) && !issuedAtOrAfter(c, req.Before) {
				// The strip would orphan ownership of a Secret known only by its
				// certificate: say whose it is first.
				if c.Annotations[storage.UsernameAnnotation] == "" {
					c.Annotations[storage.UsernameAnnotation] = req.Username
				}
				c = storage.StripCredential(c, now)
				stripped, changed = true, true
			}
		}
		if !changed {
			return false, marked, nil
		}
		c.ResourceVersion = sec.ResourceVersion
		_, uerr := o.Client.CoreV1().Secrets(o.Namespace).Update(ctx, c, metav1.UpdateOptions{})
		if apierrors.IsConflict(uerr) {
			stripped = false
			continue
		}
		if uerr != nil {
			return false, false, kerr.Wrap("ending the person's Secret", uerr)
		}
		return stripped, marked, nil
	}
	return false, false, kerr.Wrap("ending the person's Secret", apierrors.NewConflict(corev1.Resource("secrets"), f.name, errors.New("kept changing")))
}

// issuedAtOrAfter: the Secret's credential was issued at or after before
// (which is set). No issued-at counts as issued before.
func issuedAtOrAfter(sec *corev1.Secret, before time.Time) bool {
	if before.IsZero() {
		return false
	}
	t, err := time.Parse(time.RFC3339, sec.GetAnnotations()[storage.IssuedAtAnnotation])
	return err == nil && !t.Before(before)
}

// deleteDelegated deletes the delegated Secrets issued for username (with
// before, only those issued before it).
func (o Options) deleteDelegated(ctx context.Context, username string, before time.Time) (removed, remaining int, claim string, failure error) {
	return o.deleteDelegatedIf(ctx, username, func(sec *corev1.Secret) bool { return !issuedAtOrAfter(sec, before) })
}

// deleteDelegatedIf deletes the delegated Secrets of username that ended says
// yes to, each with its own uid and resourceVersion as precondition.
func (o Options) deleteDelegatedIf(ctx context.Context, username string, ended func(*corev1.Secret) bool) (removed, remaining int, claim string, failure error) {
	err := o.eachDelegated(ctx, username, func(sec *corev1.Secret) {
		if !ended(sec) {
			return
		}
		if claim == "" {
			claim = sec.GetAnnotations()[storage.ClaimAnnotation]
		}
		uid, rv := sec.UID, sec.ResourceVersion
		err := o.Client.CoreV1().Secrets(o.Namespace).Delete(ctx, sec.Name, metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &rv}})
		switch {
		case err == nil:
			removed++
		case apierrors.IsNotFound(err):
		default:
			// A conflict too: replaced meanwhile by a newer one, which a
			// repeat finds and deletes.
			remaining++
			failure = kerr.Wrap("deleting a delegated Secret", err)
		}
	})
	if err != nil {
		failure = err
	}
	return removed, remaining, claim, failure
}

// eachDelegated calls do for every delegated Secret of username, listing the
// namespace page by page.
func (o Options) eachDelegated(ctx context.Context, username string, do func(*corev1.Secret)) error {
	page := o.PageSize
	if page <= 0 {
		page = 500
	}
	opts := metav1.ListOptions{Limit: page}
	for {
		list, err := o.Client.CoreV1().Secrets(o.Namespace).List(ctx, opts)
		if err != nil {
			return kerr.Wrap("listing the delegated Secrets", err)
		}
		for i := range list.Items {
			sec := &list.Items[i]
			if storage.IsDelegatedSecretName(sec.Name) && sec.GetAnnotations()[storage.UsernameAnnotation] == username {
				do(sec)
			}
		}
		if list.Continue == "" {
			return nil
		}
		opts.Continue = list.Continue
	}
}

// UnblockRequest lifts a block.
type UnblockRequest struct {
	Username string
	Claimant *Claimant
}

// UnblockResult is what an unblock did.
type UnblockResult struct {
	// Changed: a block was there and was lifted.
	Changed bool
	// Claim is the identity on the Secrets found, "" when none says.
	Claim string
}

// Unblock lifts username's block: the annotation on its Secrets first, then
// the Person object (Active with a session, Reserved with only a reservation,
// gone for a name nobody used), and last the list of blocked people. It
// restores nothing: valid-after stays, and a credential taken out stays out. It
// reports whether anything changed. A failure part of the way is an ErrPartial:
// repeat it. A retired username is ErrRetired: it stays blocked.
func Unblock(ctx context.Context, o Options, req UnblockRequest) (UnblockResult, error) {
	var res UnblockResult
	found, err := o.find(ctx, req.Username, req.Claimant)
	if err != nil {
		return res, err
	}
	marked, hasSession, hasReservation := false, false, false
	for _, f := range found {
		if res.Claim == "" {
			res.Claim = f.sec.GetAnnotations()[storage.ClaimAnnotation]
		}
		marked = marked || f.sec.GetAnnotations()[storage.BlockedAnnotation] != ""
		if f.kind == kindReservation {
			hasReservation = true
		} else {
			hasSession = true
		}
	}
	if o.People != nil {
		p, err := o.People.Get(ctx, req.Username)
		if err != nil && !errors.Is(err, people.ErrKindMissing) {
			return res, partial(err)
		}
		if p.Retired() {
			return res, ErrRetired
		}
		marked = marked || p != nil && p.State == people.Blocked
	}
	if o.BlockedList != nil && !marked {
		// Only the list still has the name: an unblock that stopped before its last step.
		listed, err := o.BlockedList.Has(ctx, req.Username)
		if err := o.listFailure(err); err != nil {
			return res, partial(err)
		}
		marked = listed
	}
	if !marked {
		return res, nil
	}
	res.Changed = true
	// The Secrets, the object, the Secrets again. A reconcile copies the block
	// from either home to the other, from what it read before: every Secret
	// changes before the object does, so a write of the block from an older read
	// is a conflict, and one that got in between is taken off by the second round.
	lift := func() error {
		var failure error
		for _, f := range found {
			if err := o.unmark(ctx, f, req.Username); err != nil {
				failure = err
			}
		}
		return failure
	}
	if err := lift(); err != nil {
		// The Secret that still says blocked would make the reconcile block the
		// object again: stop before the object.
		return res, partial(err)
	}
	if o.People != nil {
		if _, err := people.Unblock(ctx, o.People, req.Username, hasSession, hasReservation); errors.Is(err, people.ErrRetired) {
			return res, ErrRetired // since the read above
		} else if err != nil {
			return res, partial(err)
		}
		if err := lift(); err != nil {
			return res, partial(err)
		}
	}
	if err := o.follow(ctx, req.Username); err != nil {
		return res, partial(err)
	}
	return res, nil
}

// unmark takes the block's annotation off one Secret and always changes it
// (storage.UnblockedAtAnnotation), whether it carried the annotation or not.
func (o Options) unmark(ctx context.Context, f owned, username string) error {
	for attempt := 0; attempt < attempts; attempt++ {
		sec, err := o.Client.CoreV1().Secrets(o.Namespace).Get(ctx, f.name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return kerr.Wrap("reading the person's Secret", err)
		}
		if !o.Naming.Owns(sec, username) {
			return nil
		}
		c := sec.DeepCopy()
		if c.Annotations == nil {
			c.Annotations = map[string]string{}
		}
		delete(c.Annotations, storage.BlockedAnnotation)
		c.Annotations[storage.UnblockedAtAnnotation] = time.Now().UTC().Format(time.RFC3339Nano)
		c.ResourceVersion = sec.ResourceVersion
		_, err = o.Client.CoreV1().Secrets(o.Namespace).Update(ctx, c, metav1.UpdateOptions{})
		if apierrors.IsConflict(err) {
			continue
		}
		if err != nil {
			return kerr.Wrap("lifting the block on the person's Secret", err)
		}
		return nil
	}
	return kerr.Wrap("lifting the block on the person's Secret", apierrors.NewConflict(corev1.Resource("secrets"), f.name, errors.New("kept changing")))
}
