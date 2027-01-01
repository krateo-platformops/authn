package sessions

import (
	"context"
	"errors"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// john.doe has two session names with exact names on: his own and the legacy
// johndoe-clientconfig.
const (
	mover      = "john.doe"
	moveExact  = "john.doe-clientconfig"
	moveLegacy = "johndoe-clientconfig"
)

var (
	oldAccount   = Claimant{Strategy: storage.StrategyOIDC, Issuer: "idp", Subject: "sub-" + mover}
	newAccount   = Claimant{Strategy: storage.StrategyOIDC, Issuer: "idp", Subject: "sub-new"}
	thirdAccount = Claimant{Strategy: storage.StrategyOIDC, Issuer: "idp", Subject: "sub-third"}
	moveStepUp   = storage.Naming{Exact: true}.StepUpName(mover)
	theMove      = MoveRequest{Username: mover, From: oldAccount, To: newAccount}
)

func claimed(sec *corev1.Secret, who Claimant) *corev1.Secret {
	sec.Annotations[storage.ClaimAnnotation] = who.claim()
	return sec
}

func delegatedTo(actor string, who Claimant, at time.Time) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: storage.DelegatedSecretName(mover, actor, []string{"devs"}), Namespace: ns, UID: "d",
		Annotations: map[string]string{storage.UsernameAnnotation: mover, storage.ClaimAnnotation: who.claim(), storage.IssuedAtAnnotation: at.Format(time.RFC3339)}}}
}

// everySecret is all a person can have: both session names, a step-up, a
// delegated one.
func everySecret(t *testing.T) []runtime.Object {
	return []runtime.Object{session(t, moveExact, mover), session(t, moveLegacy, mover), session(t, moveStepUp, mover),
		delegatedTo("agent", oldAccount, t0.Add(-time.Minute))}
}

// guardLookup is what the name guard reads, on the fake cluster.
type guardLookup struct {
	kubeconfig.NameLookup
	c *fake.Clientset
}

func (l guardLookup) Secret(ctx context.Context, name string) (*corev1.Secret, error) {
	s, err := l.c.CoreV1().Secrets(ns).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	return s, err
}

func (guardLookup) Owner(context.Context, string) (storage.Owner, error) {
	return storage.Owner{}, nil
}

func (l guardLookup) SessionSecret(ctx context.Context, username string) (*corev1.Secret, error) {
	return l.Secret(ctx, storage.ClientConfigSecretName(username))
}

// letIn asks the name guard itself whether who may sign in as john.doe.
func letIn(t *testing.T, c *fake.Clientset, naming storage.Naming, who Claimant) bool {
	t.Helper()
	why, err := kubeconfig.NameRefusal(t.Context(), guardLookup{c: c}, naming, kubeconfig.RefusedNames{},
		kubeconfig.Claimant{Strategy: who.Strategy, Issuer: who.Issuer, Subject: who.Subject}, mover)
	require.NoError(t, err)
	return why == ""
}

// writes counts the writes to Secrets, and fails every one after the first most.
func writes(c *fake.Clientset, most *int) *int {
	n := 0
	for _, verb := range []string{"create", "update", "patch", "delete"} {
		c.PrependReactor(verb, "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
			if n >= *most {
				return true, nil, errors.New("stopped")
			}
			n++
			return false, nil, nil
		})
	}
	return &n
}

func assertMoved(t *testing.T, c *fake.Clientset, names ...string) {
	t.Helper()
	for _, name := range names {
		s := get(t, c, name)
		require.NotNil(t, s, name)
		assert.Equal(t, newAccount.claim(), claimOn(s), name)
		assert.False(t, storage.HasCredential(s), name)
		assert.Equal(t, ended, s.Annotations[endpoints.ValidAfterAnnotation], name)
		assert.Equal(t, mover, s.Annotations[storage.UsernameAnnotation], name)
		assert.Empty(t, s.Annotations[storage.IssuedAtAnnotation], "%s: the old account's sign-in is not the new one's previous login", name)
	}
	assert.Nil(t, get(t, c, storage.DelegatedSecretName(mover, "agent", []string{"devs"})))
}

func TestMoveGivesTheNameToTheNewAccountAndEndsTheOldOne(t *testing.T) {
	for name, tc := range map[string]struct {
		naming  storage.Naming
		secrets func(*testing.T) []runtime.Object
		names   []string
	}{
		"exact and legacy names": {storage.Naming{Exact: true}, everySecret, []string{moveExact, moveLegacy, moveStepUp}},
		"legacy names only": {storage.Naming{}, func(t *testing.T) []runtime.Object {
			return []runtime.Object{session(t, moveLegacy, mover), session(t, storage.StepUpSecretName(mover), mover), delegatedTo("agent", oldAccount, t0.Add(-time.Minute))}
		}, []string{moveLegacy, storage.StepUpSecretName(mover)}},
		"no credential left, and no step-up": {storage.Naming{Exact: true}, func(t *testing.T) []runtime.Object {
			return []runtime.Object{storage.StripCredential(session(t, moveExact, mover), t0.Add(-time.Minute))}
		}, []string{moveExact}},
	} {
		t.Run(name, func(t *testing.T) {
			bystander := session(t, "alice-clientconfig", "alice")
			c := fake.NewSimpleClientset(append(tc.secrets(t), bystander)...)
			st := newMem()
			st.objs[mover] = &people.Person{Username: mover, State: people.Active}
			o := opts(c, st)
			o.Naming = tc.naming
			require.True(t, letIn(t, c, tc.naming, oldAccount), "control")

			res, err := Move(t.Context(), o, theMove)
			require.NoError(t, err)
			assert.True(t, res.Moved)
			assert.True(t, res.Changed)
			assert.Equal(t, oldAccount.claim(), res.Held)
			assertMoved(t, c, tc.names...)
			assert.True(t, letIn(t, c, tc.naming, newAccount))
			assert.False(t, letIn(t, c, tc.naming, oldAccount))
			assert.False(t, letIn(t, c, tc.naming, thirdAccount))
			assert.Equal(t, ended, st.objs[mover].ValidAfter)
			assert.Equal(t, people.Active, st.objs[mover].State)
			assert.Equal(t, people.EndedYes, st.objs[mover].SignInEnded)
			assert.Equal(t, bystander.Annotations, get(t, c, "alice-clientconfig").Annotations, "nobody else's")
			assert.True(t, storage.HasCredential(get(t, c, "alice-clientconfig")))
		})
	}
}

// A stop after each write leaves nobody in who shouldn't be, and the same call
// again finishes the job.
func TestMoveStoppedAfterEachWriteIsFinishedByARepeat(t *testing.T) {
	naming := storage.Naming{Exact: true}
	const total = 4 // exact, legacy, step-up, delegated
	for stop := 0; stop < total; stop++ {
		c := fake.NewSimpleClientset(everySecret(t)...)
		most := stop
		n := writes(c, &most)
		res, err := Move(t.Context(), opts(c, newMem()), theMove)
		require.Error(t, err, "stop %d", stop)
		require.Equal(t, stop, *n)
		assert.Equal(t, stop > 0, errors.Is(err, ErrPartial), "stop %d", stop)
		assert.Equal(t, stop, res.CredentialsRemoved, "stop %d", stop)
		if stop > 0 {
			assert.Equal(t, total-stop, res.CredentialsRemaining, "stop %d: the delegated one counts too", stop)
		}

		assert.Equal(t, stop == 0, letIn(t, c, naming, oldAccount), "stop %d: the old account", stop)
		assert.Equal(t, stop >= 2, letIn(t, c, naming, newAccount), "stop %d: the new account", stop)
		assert.False(t, letIn(t, c, naming, thirdAccount), "stop %d: a third account", stop)
		if stop > 0 {
			err := kubeconfig.CheckTokenEnded(t.Context(), guardLookup{c: c}, naming, mover, t0)
			assert.Equal(t, kubeconfig.RefusalSessionEnded, kubeconfig.RefusalOf(err), "stop %d: the old account's token", stop)
		}

		most = 100
		res, err = Move(t.Context(), opts(c, newMem()), theMove)
		require.NoError(t, err, "stop %d", stop)
		assert.Equal(t, stop < 2, res.Moved, "stop %d: whether the repeat moved a session", stop)
		assert.True(t, res.Changed, "stop %d", stop)
		assertMoved(t, c, moveExact, moveLegacy, moveStepUp)
		assert.Equal(t, total, *n, "stop %d: every Secret is written once", stop)

		// And again: nothing left.
		res, err = Move(t.Context(), opts(c, newMem()), theMove)
		require.NoError(t, err)
		assert.Equal(t, MoveResult{}, res)
		assert.Equal(t, total, *n)
	}
}

// Once the new account signed in, a repeat finishes the old one's leftovers and
// leaves the new sign-in alone, a day later too.
func TestMoveRepeatedAfterTheNewAccountSignedIn(t *testing.T) {
	limit := t0.Add(-24 * time.Hour)
	signedIn := func(name string) *corev1.Secret {
		return issuedAt(withLimit(claimed(session(t, name, mover), newAccount), limit), limit)
	}
	c := fake.NewSimpleClientset(signedIn(moveExact), signedIn(moveStepUp),
		delegatedTo("agent", oldAccount, limit.Add(-time.Minute)), // left over
		delegatedTo("agent-2", newAccount, limit),                 // the new account's
	)
	st := newMem()
	st.objs[mover] = &people.Person{Username: mover, State: people.Active, SignInEnded: people.EndedNo}
	res, err := Move(t.Context(), opts(c, st), theMove)
	require.NoError(t, err)
	assert.Equal(t, people.EndedNo, st.objs[mover].SignInEnded, "the new account's sign-in goes on")
	assert.False(t, res.Moved)
	assert.True(t, res.Changed)
	assert.Equal(t, 1, res.CredentialsRemoved)
	assert.Empty(t, res.Held)
	for _, name := range []string{moveExact, moveStepUp} {
		s := get(t, c, name)
		assert.True(t, storage.HasCredential(s), name)
		assert.Equal(t, endpoints.FormatValidAfter(limit), s.Annotations[endpoints.ValidAfterAnnotation], "%s: valid-after stays", name)
	}
	assert.NotNil(t, get(t, c, storage.DelegatedSecretName(mover, "agent-2", []string{"devs"})))
	assert.Nil(t, get(t, c, storage.DelegatedSecretName(mover, "agent", []string{"devs"})))
}

// A name whose identity somebody wrote by hand has no valid-after: a repeat
// must not take that for "everything is old".
func TestMoveRepeatedWithoutAValidAfterEndsNothingOfTheNewAccount(t *testing.T) {
	c := fake.NewSimpleClientset(claimed(session(t, moveExact, mover), newAccount), delegatedTo("agent", newAccount, t0))
	res, err := Move(t.Context(), opts(c, newMem()), theMove)
	require.NoError(t, err)
	assert.Equal(t, MoveResult{SignInOpen: true}, res)
	assert.True(t, storage.HasCredential(get(t, c, moveExact)))
	assert.NotNil(t, get(t, c, storage.DelegatedSecretName(mover, "agent", []string{"devs"})))
}

func TestMoveRefusals(t *testing.T) {
	with := func(change func(*MoveRequest)) MoveRequest {
		r := theMove
		change(&r)
		return r
	}
	named := func(username string) MoveRequest { return with(func(r *MoveRequest) { r.Username = username }) }
	noClaim := session(t, moveExact, mover)
	delete(noClaim.Annotations, storage.ClaimAnnotation)
	marked := session(t, moveLegacy, mover)
	marked.Annotations[storage.BlockedAnnotation] = "2026-12-23T09:00:00Z"
	service := session(t, moveExact, mover)
	service.Annotations[storage.StrategyAnnotation] = "serviceaccount"
	unknown := session(t, moveExact, mover)
	unknown.Annotations[storage.StrategyAnnotation] = string(storage.StrategyUnknown)
	blocked := newMem()
	blocked.objs[mover] = &people.Person{Username: mover, State: people.Blocked}

	for name, tc := range map[string]struct {
		req     MoveRequest
		secrets []runtime.Object
		people  *memStore
		want    error
		held    string
	}{
		"another holder than from":     {theMove, []runtime.Object{claimed(session(t, moveExact, mover), thirdAccount)}, nil, ErrNotFrom, thirdAccount.claim()},
		"two holders":                  {theMove, []runtime.Object{session(t, moveExact, mover), claimed(session(t, moveLegacy, mover), thirdAccount)}, nil, ErrNotFrom, oldAccount.claim()},
		"nobody holds it":              {theMove, nil, nil, ErrNotHeld, ""},
		"only reserved":                {theMove, []runtime.Object{reservation(moveExact, mover)}, nil, ErrNotHeld, oldAccount.claim()},
		"no identity on the Secret":    {theMove, []runtime.Object{noClaim}, nil, ErrNoIdentity, ""},
		"no identity on one of two":    {theMove, []runtime.Object{noClaim, session(t, moveLegacy, mover)}, nil, ErrNoIdentity, ""},
		"another username's Secret":    {theMove, []runtime.Object{session(t, moveLegacy, "johndoe")}, nil, ErrNotHeld, ""},
		"blocked, on a Secret":         {theMove, []runtime.Object{session(t, moveExact, mover), marked}, nil, ErrBlocked, oldAccount.claim()},
		"blocked, on the object":       {theMove, []runtime.Object{session(t, moveExact, mover)}, blocked, ErrBlocked, oldAccount.claim()},
		"a service's":                  {theMove, []runtime.Object{service}, nil, ErrNotAPerson, ""},
		"a sign-in of unknown origin":  {theMove, []runtime.Object{unknown}, nil, ErrOriginUnknown, ""},
		"a system name":                {named("system:admin"), nil, nil, ErrNotAPerson, ""},
		"a platform identity":          {named("krateo:pam:user:x"), nil, nil, ErrNotAPerson, ""},
		"a reserved name":              {named("admin"), []runtime.Object{session(t, "admin-clientconfig", "admin")}, nil, ErrNameReserved, ""},
		"a name authn doesn't issue":   {named("John_Doe"), nil, nil, ErrNameNotIssued, ""},
		"an empty name":                {named(""), nil, nil, ErrNotAPerson, ""},
		"another holder, step-up only": {theMove, []runtime.Object{session(t, moveStepUp, mover)}, nil, ErrNotHeld, ""},
	} {
		for _, dryRun := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				c := fake.NewSimpleClientset(tc.secrets...)
				most := 0
				writes(c, &most)
				o := opts(c, newMem())
				if tc.people != nil {
					o.People = tc.people
				}
				tc.req.DryRun = dryRun
				res, err := Move(t.Context(), o, tc.req)
				require.ErrorIs(t, err, tc.want)
				assert.NotErrorIs(t, err, ErrPartial)
				assert.False(t, res.Changed)
				assert.Equal(t, tc.held, res.Held)
			})
		}
	}
}

// What can't be read refuses, before anything is written.
func TestMoveWritesNothingWhenTheBlockCantBeRead(t *testing.T) {
	c := fake.NewSimpleClientset(everySecret(t)...)
	most := 0
	writes(c, &most)
	_, err := Move(t.Context(), opts(c, unreadablePeople{newMem()}), theMove)
	require.ErrorContains(t, err, "unreadable")
	assert.NotErrorIs(t, err, ErrPartial)
}

type unreadablePeople struct{ *memStore }

func (unreadablePeople) Get(context.Context, string) (*people.Person, error) {
	return nil, errors.New("unreadable")
}

func TestMoveDryRunWritesNothing(t *testing.T) {
	c := fake.NewSimpleClientset(everySecret(t)...)
	st := newMem()
	st.objs[mover] = &people.Person{Username: mover, State: people.Active}
	most := 0
	writes(c, &most)
	req := theMove
	req.DryRun = true
	res, err := Move(t.Context(), opts(c, st), req)
	require.NoError(t, err)
	assert.Equal(t, MoveResult{SignInOpen: true, Held: oldAccount.claim()}, res)
	assert.Empty(t, st.objs[mover].ValidAfter)
}

// conflictOnce answers the first update of a Secret with a conflict, after
// having put now in its place.
func conflictOnce(t *testing.T, c *fake.Clientset, now *corev1.Secret) {
	t.Helper()
	done := false
	c.PrependReactor("update", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if done || a.(k8stesting.UpdateAction).GetObject().(*corev1.Secret).Name != now.Name {
			return false, nil, nil
		}
		done = true
		require.NoError(t, c.Tracker().Update(corev1.SchemeGroupVersion.WithResource("secrets"), now, ns))
		return true, nil, apierrors.NewConflict(corev1.Resource("secrets"), now.Name, nil)
	})
}

// Somebody else's write between the read and the update: everything is judged
// again on what is there now.
func TestMoveJudgesAgainAfterAConflict(t *testing.T) {
	blocked := session(t, moveExact, mover)
	blocked.Annotations[storage.BlockedAnnotation] = "2026-12-23T10:00:00Z"
	for name, tc := range map[string]struct {
		now  *corev1.Secret
		want error
		in   Claimant
	}{
		"the old account signed in":     {issuedAt(session(t, moveExact, mover), t0), nil, newAccount},
		"another move won":              {claimed(session(t, moveExact, mover), thirdAccount), ErrNotFrom, thirdAccount},
		"the same move, sent twice":     {withLimit(claimed(session(t, moveExact, mover), newAccount), t0.Add(settle)), nil, newAccount},
		"the person was blocked by now": {blocked, ErrBlocked, oldAccount},
	} {
		t.Run(name, func(t *testing.T) {
			c := fake.NewSimpleClientset(session(t, moveExact, mover))
			conflictOnce(t, c, tc.now)
			_, err := Move(t.Context(), opts(c, newMem()), theMove)
			if tc.want == nil {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, tc.want)
				assert.NotErrorIs(t, err, ErrPartial)
			}
			assert.Equal(t, tc.in.claim(), claimOn(get(t, c, moveExact)))
		})
	}
}

// Two moves to two accounts at the same time: the one that loses the first
// Secret never writes the second.
func TestMoveThatLosesTheFirstSecretStops(t *testing.T) {
	c := fake.NewSimpleClientset(everySecret(t)...)
	conflictOnce(t, c, claimed(session(t, moveExact, mover), thirdAccount))
	_, err := Move(t.Context(), opts(c, newMem()), theMove)
	require.ErrorIs(t, err, ErrNotFrom)
	for _, name := range []string{moveLegacy, moveStepUp} {
		assert.Equal(t, oldAccount.claim(), claimOn(get(t, c, name)), name)
	}
	other := theMove
	other.To = thirdAccount
	_, err = Move(t.Context(), opts(c, newMem()), other)
	require.NoError(t, err, "the one that won finishes")
	assert.True(t, letIn(t, c, storage.Naming{Exact: true}, thirdAccount))
	assert.False(t, letIn(t, c, storage.Naming{Exact: true}, newAccount))
}

// The old account's sign-in that was under way created the Secret under the
// exact name after the first look.
func TestMoveLooksAgainForASecretCreatedMeanwhile(t *testing.T) {
	c := fake.NewSimpleClientset(session(t, moveLegacy, mover))
	late := session(t, moveExact, mover)
	added := false
	c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		if !added {
			added = true
			require.NoError(t, c.Tracker().Add(late))
		}
		return false, nil, nil
	})
	_, err := Move(t.Context(), opts(c, newMem()), theMove)
	require.NoError(t, err)
	assertMoved(t, c, moveExact, moveLegacy)
	assert.True(t, letIn(t, c, storage.Naming{Exact: true}, newAccount))
	assert.False(t, letIn(t, c, storage.Naming{Exact: true}, oldAccount))
}

// A name reserved under the exact name beside a sign-in under the legacy one:
// both say whose the name is, so both move.
func TestMoveTakesAReservationBesideASignInAlong(t *testing.T) {
	c := fake.NewSimpleClientset(reservation(moveExact, mover), session(t, moveLegacy, mover))
	res, err := Move(t.Context(), opts(c, newMem()), theMove)
	require.NoError(t, err)
	assert.True(t, res.Moved)
	assert.True(t, isReservationLike(get(t, c, moveExact)))
	assert.True(t, letIn(t, c, storage.Naming{Exact: true}, newAccount))
	assert.False(t, letIn(t, c, storage.Naming{Exact: true}, oldAccount))
}

// Back again: the same call with from and to exchanged.
func TestMoveBack(t *testing.T) {
	c := fake.NewSimpleClientset(everySecret(t)...)
	_, err := Move(t.Context(), opts(c, newMem()), theMove)
	require.NoError(t, err)
	res, err := Move(t.Context(), opts(c, newMem()), MoveRequest{Username: mover, From: newAccount, To: oldAccount})
	require.NoError(t, err)
	assert.True(t, res.Moved)
	assert.True(t, letIn(t, c, storage.Naming{Exact: true}, oldAccount))
	assert.False(t, letIn(t, c, storage.Naming{Exact: true}, newAccount))
}

// A valid-after further ahead than the move's own stays.
func TestMoveNeverMovesValidAfterBack(t *testing.T) {
	c := fake.NewSimpleClientset(withLimit(session(t, moveExact, mover), t0.Add(time.Minute)))
	_, err := Move(t.Context(), opts(c, newMem()), theMove)
	require.NoError(t, err)
	assert.Equal(t, endpoints.FormatValidAfter(t0.Add(time.Minute)), get(t, c, moveExact).Annotations[endpoints.ValidAfterAnnotation])
}

// A session Secret that never recorded a strategy looks like a reservation once
// its credential is out. It is a sign-in's: a repeat goes on from there.
func TestMoveRepeatedWithSecretsThatRecordNoStrategy(t *testing.T) {
	bare := func(name string) *corev1.Secret {
		s := session(t, name, mover)
		delete(s.Annotations, storage.StrategyAnnotation)
		return s
	}
	c := fake.NewSimpleClientset(bare(moveExact), bare(moveLegacy))
	most := 1
	writes(c, &most)
	_, err := Move(t.Context(), opts(c, newMem()), theMove)
	require.ErrorIs(t, err, ErrPartial)
	most = 100
	res, err := Move(t.Context(), opts(c, newMem()), theMove)
	require.NoError(t, err)
	assert.True(t, res.Moved)
	assertMoved(t, c, moveExact, moveLegacy)

	// And nobody takes the stripped one for a free name.
	res, err = Move(t.Context(), opts(c, newMem()), theMove)
	require.NoError(t, err)
	assert.Equal(t, MoveResult{}, res)
	assert.True(t, isReservationLike(reservation(moveExact, mover)), "control: a reservation is one")
}

// What is left can't be counted when the Secrets can't be listed: no number, and
// never one that leaves the delegated ones out.
func TestMoveThatCantCountWhatIsLeft(t *testing.T) {
	c := fake.NewSimpleClientset(everySecret(t)...)
	most := 1
	writes(c, &most)
	c.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("down") })
	res, err := Move(t.Context(), opts(c, newMem()), theMove)
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, 1, res.CredentialsRemoved)
	assert.Zero(t, res.CredentialsRemaining)
}

// A block between the two session Secrets stops the move: it lifts none, and lets
// nobody in. After the block, the same call finishes.
func TestMoveStopsAtABlockThatArrivesHalfWay(t *testing.T) {
	naming := storage.Naming{Exact: true}
	secrets := corev1.SchemeGroupVersion.WithResource("secrets")
	c := fake.NewSimpleClientset(everySecret(t)...)
	added := false
	c.PrependReactor("update", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if !added && a.(k8stesting.UpdateAction).GetObject().(*corev1.Secret).Name == moveExact {
			added = true
			blocked := session(t, moveLegacy, mover)
			blocked.Annotations[storage.BlockedAnnotation] = "2026-12-23T10:00:00Z"
			require.NoError(t, c.Tracker().Update(secrets, blocked, ns))
		}
		return false, nil, nil
	})
	res, err := Move(t.Context(), opts(c, newMem()), theMove)
	require.ErrorIs(t, err, ErrPartial)
	require.ErrorIs(t, err, ErrBlocked)
	assert.Equal(t, 1, res.CredentialsRemoved)
	assert.Equal(t, 3, res.CredentialsRemaining)
	legacy := get(t, c, moveLegacy)
	assert.NotEmpty(t, legacy.Annotations[storage.BlockedAnnotation])
	assert.Equal(t, oldAccount.claim(), claimOn(legacy))
	assert.False(t, letIn(t, c, naming, oldAccount))
	assert.False(t, letIn(t, c, naming, newAccount))

	_, err = Move(t.Context(), opts(c, newMem()), theMove)
	require.ErrorIs(t, err, ErrBlocked)
	assert.NotErrorIs(t, err, ErrPartial, "refused, with nothing written")

	delete(legacy.Annotations, storage.BlockedAnnotation)
	require.NoError(t, c.Tracker().Update(secrets, legacy, ns))
	_, err = Move(t.Context(), opts(c, newMem()), theMove)
	require.NoError(t, err)
	assertMoved(t, c, moveExact, moveLegacy, moveStepUp)
}

type noNote struct{ *memStore }

func (noNote) Upsert(context.Context, string, func(*people.Person) *people.Person) error {
	return errors.New("down")
}

// The Person's valid-after is the last write: when it fails, the repeat makes it.
func TestMoveWhosePersonCantBeWrittenIsFinishedByARepeat(t *testing.T) {
	c := fake.NewSimpleClientset(everySecret(t)...)
	st := newMem()
	st.objs[mover] = &people.Person{Username: mover, State: people.Active}
	res, err := Move(t.Context(), opts(c, noNote{st}), theMove)
	require.ErrorIs(t, err, ErrPartial)
	assert.True(t, res.Moved)
	assert.Equal(t, 4, res.CredentialsRemoved)
	assert.Zero(t, res.CredentialsRemaining)
	assertMoved(t, c, moveExact, moveLegacy, moveStepUp)
	assert.Empty(t, st.objs[mover].ValidAfter)

	res, err = Move(t.Context(), opts(c, st), theMove)
	require.NoError(t, err)
	assert.False(t, res.Moved)
	assert.Equal(t, ended, st.objs[mover].ValidAfter)
}

// Without people.namespace there is no Person store.
func TestMoveWithoutAPersonStore(t *testing.T) {
	c := fake.NewSimpleClientset(everySecret(t)...)
	_, err := Move(t.Context(), opts(c, nil), theMove)
	require.NoError(t, err)
	assertMoved(t, c, moveExact, moveLegacy, moveStepUp)
}

// A valid-after that can't be read is replaced by the move's own: kept, it would
// keep the new account out.
func TestMoveReplacesAnUnreadableValidAfter(t *testing.T) {
	s := session(t, moveExact, mover)
	s.Annotations[endpoints.ValidAfterAnnotation] = "yesterday"
	c := fake.NewSimpleClientset(s)
	_, err := Move(t.Context(), opts(c, newMem()), theMove)
	require.NoError(t, err)
	assertMoved(t, c, moveExact)
}
