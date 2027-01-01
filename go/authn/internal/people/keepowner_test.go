package people

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8stesting "k8s.io/client-go/testing"
)

func claimOf(sub string) string { return storage.EncodeClaim(storage.StrategyOIDC, "https://idp", sub) }

func ownerOn(t *testing.T, st Store, username string) string {
	t.Helper()
	p, err := st.Get(t.Context(), username)
	require.NoError(t, err)
	if p == nil {
		return ""
	}
	return p.OwnerHash
}

// A sign-in and a reserve note the owner where nothing is noted, and never change
// one. With the setting off they write none, and leave one that is there.
func TestTheRecorderNotesTheOwnerOnce(t *testing.T) {
	signIn := func(r *Recorder, sub string) {
		r.SignedIn(t.Context(), "alice", "oidc", "human", at(9, 0), at(10, 0), nil, claimOf(sub))
	}
	reserve := func(r *Recorder, sub string) { r.Reserved(t.Context(), "alice", claimOf(sub)) }
	mine, theirs := storage.OwnerHash("alice", claimOf("1")), storage.OwnerHash("alice", claimOf("2"))
	for name, do := range map[string]func(*Recorder, string){"sign-in": signIn, "reserve": reserve} {
		t.Run(name, func(t *testing.T) {
			for _, there := range []State{"", Reserved, Active, Blocked} {
				st, _ := realStore()
				if there != "" {
					plant(t, st, "alice", Person{State: there})
				}
				do(&Recorder{Store: st}, "1")
				assert.Empty(t, ownerOn(t, st, "alice"), "off: %q", there)
				on := &Recorder{Store: st, KeepOwner: true}
				do(on, "1")
				assert.Equal(t, mine, ownerOn(t, st, "alice"), "on: %q", there)
				do(on, "2")
				assert.Equal(t, mine, ownerOn(t, st, "alice"), "another's never replaces it: %q", there)
				do(&Recorder{Store: st}, "2")
				assert.Equal(t, mine, ownerOn(t, st, "alice"), "off: it stays: %q", there)
				if there == Blocked {
					p, _ := st.Get(t.Context(), "alice")
					assert.Equal(t, Blocked, p.State)
				}
			}
		})
	}
	assert.NotEqual(t, mine, theirs)
}

// A retry runs later: the name may be another identity's by then, so it notes no
// owner. The reconcile does, from the Secret.
func TestARetryNotesNoOwner(t *testing.T) {
	for _, do := range []func(*Recorder){
		func(r *Recorder) { r.Reserved(t.Context(), "alice", claimOf("1")) },
		func(r *Recorder) {
			r.SignedIn(t.Context(), "alice", "oidc", "human", at(9, 0), at(10, 0), nil, claimOf("1"))
		},
	} {
		st, _ := realStore()
		r := &Recorder{Store: &flaky{Store: st, fails: 1}, KeepOwner: true, After: (&fakeClock{}).After, Log: zerolog.Nop()}
		do(r)
		r.Wait()
		p, err := st.Get(t.Context(), "alice")
		require.NoError(t, err)
		require.NotNil(t, p)
		assert.Empty(t, p.OwnerHash)
	}
}

// A release takes the object only from the identity it says, and one that
// failed is an error with the setting on, where the object holds the name.
func TestReleasedLooksAtTheOwner(t *testing.T) {
	mine := storage.OwnerHash("r", claimOf("1"))
	for name, tc := range map[string]struct {
		on   bool
		p    Person
		gone bool
	}{
		"its own":                {on: true, p: Person{State: Reserved, OwnerHash: mine}, gone: true},
		"its own, off":           {p: Person{State: Reserved, OwnerHash: mine}, gone: true},
		"no owner noted":         {on: true, p: Person{State: Reserved}, gone: true},
		"another's":              {on: true, p: Person{State: Reserved, OwnerHash: storage.OwnerHash("r", claimOf("2"))}},
		"another's, off":         {p: Person{State: Reserved, OwnerHash: storage.OwnerHash("r", claimOf("2"))}},
		"its own, but signed in": {on: true, p: Person{State: Active, OwnerHash: mine}},
	} {
		st, _ := realStore()
		plant(t, st, "r", tc.p)
		require.NoError(t, (&Recorder{Store: st, KeepOwner: tc.on}).Released(t.Context(), "r", claimOf("1")), name)
		p, err := st.Get(t.Context(), "r")
		require.NoError(t, err)
		assert.Equal(t, tc.gone, p == nil, name)
	}

	for _, on := range []bool{false, true} {
		st, _ := realStore()
		plant(t, st, "r", Person{State: Reserved, OwnerHash: mine})
		r := &Recorder{Store: &delFlaky{Store: st, fails: 1}, KeepOwner: on, After: never, Log: zerolog.Nop()}
		assert.Equal(t, on, r.Released(t.Context(), "r", claimOf("1")) != nil)
		if on {
			require.NoError(t, r.Released(t.Context(), "r", claimOf("1")), "a repeat finishes it")
			assert.Empty(t, ownerOn(t, st, "r"))
		}
	}
}

// The reconcile notes the owner of everybody who has a Secret that says it:
// sessions, reservations and blocked ones.
func TestReconcileNotesMissingOwners(t *testing.T) {
	blockedSession := sessionSecret("bea-clientconfig", "bea", "ldap", humanGroups, "2026-12-23T12:00:00Z")
	blockedSession.Annotations[storage.BlockedAnnotation] = "2026-12-23T10:00:00Z"
	blockedReservation := reservation("ben")
	blockedReservation.Annotations[storage.BlockedAnnotation] = "2026-12-23T10:00:00Z"
	noClaim := sessionSecret("old-clientconfig", "old", "oidc", humanGroups, "2026-12-23T12:00:00Z")
	delete(noClaim.Annotations, storage.ClaimAnnotation)
	secs := []*corev1.Secret{
		sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z"),
		blockedSession, reservation("rob"), blockedReservation, noClaim,
	}
	st, c := realStore()
	kc := secretClient(t, secs...)
	o := reconcileOpts(st, kc)
	_, err := Reconcile(t.Context(), o)
	require.NoError(t, err)
	for _, s := range secs {
		assert.Empty(t, ownerOn(t, st, storage.IssuedTo(s)), "off")
	}
	o.KeepOwner = true
	_, err = Reconcile(t.Context(), o)
	require.NoError(t, err)
	for _, s := range secs {
		u := storage.IssuedTo(s)
		assert.Equal(t, storage.OwnerHash(u, s.Annotations[storage.ClaimAnnotation]), ownerOn(t, st, u), u)
		if u == "old" {
			assert.Empty(t, ownerOn(t, st, u), "a Secret that doesn't say")
		}
	}
	n := writes(c)
	o.KeepOwner = false
	for range 2 { // off it stays, and nothing is written again
		_, err = Reconcile(t.Context(), o)
		require.NoError(t, err)
		o.KeepOwner = true
	}
	assert.Equal(t, n, writes(c))
	assert.NotEmpty(t, ownerOn(t, st, "alice"))
}

// An object that says whose a reserved name is holds the name without its Secret,
// whatever the setting is now. One that doesn't say goes, as before.
func TestReconcileKeepsAReservedNameWithAnOwner(t *testing.T) {
	for _, on := range []bool{true, false} {
		st, c := realStore()
		plant(t, st, "held", Person{State: Reserved, OwnerHash: storage.OwnerHash("held", claimOf("1"))})
		plant(t, st, "plain", Person{State: Reserved})
		o := reconcileOpts(st, secretClient(t))
		o.KeepOwner = on
		before := len(c.c.Actions())
		res, err := Reconcile(t.Context(), o)
		require.NoError(t, err)
		assert.Equal(t, ReconcileResult{Deleted: 1}, res)
		for _, action := range c.c.Actions()[before:] {
			if get, ok := action.(k8stesting.GetAction); ok {
				assert.NotEqual(t, Name("held"), get.GetName(), "the list says it: no call for each such name")
			}
		}
		deleted, err := st.DeleteReserved(t.Context(), "held", "")
		require.NoError(t, err)
		assert.False(t, deleted, "nor by a release that isn't its owner's")
		assert.NotEmpty(t, ownerOn(t, st, "held"))
		p, _ := st.Get(t.Context(), "plain")
		assert.Nil(t, p)
	}
}

// A reservation that is released, or released and made for somebody else, while
// the pass writes its object: the object doesn't hold the name for the old one.
func TestReconcileDoesNotBringAReleasedNameBack(t *testing.T) {
	for name, now := range map[string]*corev1.Secret{"released": nil, "another's now": func() *corev1.Secret {
		s := reservation("rob")
		s.Annotations[storage.ClaimAnnotation] = claimOf("else")
		return s
	}()} {
		st, _ := realStore()
		kc := secretClient(t, reservation("rob"))
		o := reconcileOpts(st, kc)
		o.KeepOwner = true
		kc.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
			if now != nil {
				return true, now, nil
			}
			return false, nil, nil
		})
		o.Store = beforeUpsert{st, func() {
			if now == nil {
				_ = kc.CoreV1().Secrets("krateo-system").Delete(context.Background(), "rob-clientconfig", metav1.DeleteOptions{})
			}
		}}
		_, err := Reconcile(t.Context(), o)
		require.NoError(t, err, name)
		p, err := st.Get(t.Context(), "rob")
		require.NoError(t, err, name)
		assert.Nil(t, p, name)
	}
}

// beforeUpsert is a Store before whose writes something happens.
type beforeUpsert struct {
	Store
	do func()
}

func (s beforeUpsert) Upsert(ctx context.Context, u string, apply func(*Person) *Person) error {
	s.do()
	return s.Store.Upsert(ctx, u, apply)
}

// counted ends the context at the nth list, so RunReconcile does n passes.
type counted struct {
	Store
	n    *int
	stop func()
}

func (c counted) List(ctx context.Context) ([]Person, error) {
	if *c.n--; *c.n == 0 {
		c.stop()
	}
	return c.Store.List(context.WithoutCancel(ctx))
}

// A Secret and an object that don't say the same: one warning with a count and no
// name, however many passes there are, and neither is changed.
func TestReconcileCountsOwnersThatDiffer(t *testing.T) {
	st, c := realStore()
	var secs []*corev1.Secret
	for _, u := range []string{"alice", "bob", "carol"} {
		secs = append(secs, sessionSecret(u+"-clientconfig", u, "oidc", humanGroups, "2026-12-23T12:00:00Z"))
	}
	kc := secretClient(t, secs...)
	o := reconcileOpts(st, kc)
	o.KeepOwner = true
	_, err := Reconcile(t.Context(), o)
	require.NoError(t, err)
	wrong := strings.Repeat("0", 64)
	for _, u := range []string{"alice", "bob"} {
		require.NoError(t, st.Upsert(t.Context(), u, func(p *Person) *Person { p.OwnerHash = wrong; return p }))
	}
	before := writes(c)
	res, err := Reconcile(t.Context(), o)
	require.NoError(t, err)
	assert.Equal(t, ReconcileResult{Sessions: 3, OwnerDiffers: 2}, res)

	var logs logBuf
	o.Log = zerolog.New(&logs).Level(zerolog.WarnLevel)
	o.Interval = time.Millisecond
	ctx, cancel := context.WithCancel(t.Context())
	n := 4
	o.Store = counted{st, &n, cancel}
	RunReconcile(ctx, o)
	assert.LessOrEqual(t, n, 0)
	assert.Equal(t, 1, strings.Count(logs.String(), "\n"), logs.String())
	assert.Contains(t, logs.String(), `"names":2`)
	for _, s := range []string{"alice", "bob", wrong, "sub-"} {
		assert.NotContains(t, logs.String(), s)
	}
	assert.Equal(t, before, writes(c), "the object isn't corrected")
	for _, a := range kc.Actions() {
		assert.NotContains(t, []string{"update", "delete", "patch"}, a.GetVerb(), "nor the Secret")
	}
	assert.Equal(t, wrong, ownerOn(t, st, "alice"))

	o.Store, o.KeepOwner = st, false
	res, err = Reconcile(t.Context(), o)
	require.NoError(t, err)
	assert.Zero(t, res.OwnerDiffers, "off: not compared")
}

// The objects are listed before the Secrets: a name moved in between differs in
// the lists only.
func TestAMoveDuringAPassIsNoDifference(t *testing.T) {
	st, _ := realStore()
	sec := sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z")
	plant(t, st, "alice", Person{State: Active, OwnerHash: storage.OwnerHash("alice", sec.Annotations[storage.ClaimAnnotation])})
	o := reconcileOpts(staleOwner{st}, secretClient(t, sec))
	o.KeepOwner = true
	res, err := Reconcile(t.Context(), o)
	require.NoError(t, err)
	assert.Zero(t, res.OwnerDiffers)
}

type staleOwner struct{ Store }

func (s staleOwner) List(ctx context.Context) ([]Person, error) {
	all, err := s.Store.List(ctx)
	for i := range all {
		all[i].OwnerHash = storage.OwnerHash(all[i].Username, claimOf("before"))
	}
	return all, err
}

// An unblock without any Secret: the object that says whose the name is stays.
func TestUnblockKeepsAnObjectWithAnOwner(t *testing.T) {
	for name, tc := range map[string]struct {
		p    Person
		want State // "": gone
	}{
		"signed in":           {Person{State: Blocked, Strategy: "oidc", OwnerHash: "x"}, Active},
		"reserved":            {Person{State: Blocked, OwnerHash: "x"}, Reserved},
		"signed in, no owner": {Person{State: Blocked, Strategy: "oidc"}, ""},
		"reserved, no owner":  {Person{State: Blocked}, ""},
	} {
		st, _ := realStore()
		plant(t, st, "alice", tc.p)
		changed, err := Unblock(t.Context(), st, "alice", false, false)
		require.NoError(t, err, name)
		assert.True(t, changed, name)
		p, _ := st.Get(t.Context(), "alice")
		if tc.want == "" {
			assert.Nil(t, p, name)
			continue
		}
		require.NotNil(t, p, name)
		assert.Equal(t, tc.want, p.State, name)
		assert.Equal(t, tc.p.OwnerHash, p.OwnerHash, name)
	}
}

// Block and NoteValidAfter keep the owner.
func TestABlockKeepsTheOwner(t *testing.T) {
	st, _ := realStore()
	plant(t, st, "alice", Person{State: Active, Strategy: "oidc", OwnerHash: "x"})
	_, _, err := Block(t.Context(), st, "alice", "2026-12-23T10:00:00Z")
	require.NoError(t, err)
	require.NoError(t, NoteValidAfter(t.Context(), st, "alice", "2026-12-23T11:00:00Z", true))
	assert.Equal(t, "x", ownerOn(t, st, "alice"))
}

// Owner: what the object says; nobody can tell is an error, never "nobody's",
// the kind that isn't installed included.
func TestBlockerOwner(t *testing.T) {
	st, _ := realStore()
	b := &Blocker{Store: st, Log: zerolog.Nop()}
	got, err := b.Owner(t.Context(), "alice")
	require.NoError(t, err)
	assert.Equal(t, storage.Owner{Username: "alice"}, got)
	assert.False(t, got.Known())

	h := storage.OwnerHash("alice", claimOf("1"))
	plant(t, st, "alice", Person{State: Active, Strategy: "oidc", OwnerHash: h, ValidAfter: "2026-12-23T10:00:00Z"})
	plant(t, st, "rob", Person{State: Reserved, OwnerHash: storage.OwnerHash("rob", claimOf("1"))})
	plant(t, st, "eve", Person{State: Active, OwnerHash: storage.OwnerHash("eve", claimOf("2"))})
	plant(t, st, "old", Person{State: Active})
	got, err = b.Owner(t.Context(), "alice")
	require.NoError(t, err)
	assert.Equal(t, storage.Owner{Username: "alice", Hash: h, SignedIn: true, ValidAfter: "2026-12-23T10:00:00Z"}, got)

	owned, err := b.Owned(t.Context(), claimOf("1"))
	require.NoError(t, err)
	names := map[string]bool{}
	for _, o := range owned {
		names[o.Username] = o.SignedIn
	}
	assert.Equal(t, map[string]bool{"alice": true, "rob": false}, names)

	boom := errors.New("apiserver down")
	m := newMemStore()
	m.getErr = []error{boom}
	_, err = (&Blocker{Store: m}).Owner(t.Context(), "alice")
	require.NoError(t, err, "one failure is repeated")
	for _, e := range []error{boom, ErrKindMissing} {
		m = newMemStore()
		m.getErr = []error{e, e}
		_, err = (&Blocker{Store: m}).Owner(t.Context(), "alice")
		require.ErrorIs(t, err, e)
	}
	for _, b := range []*Blocker{nil, {}} {
		_, err = b.Owner(t.Context(), "alice")
		require.Error(t, err)
		_, err = b.Owned(t.Context(), claimOf("1"))
		require.Error(t, err)
	}
}

// A value that is no text is somebody's.
func TestAnOwnerThatCannotBeReadIsSomebodys(t *testing.T) {
	c := newClient()
	st := NewStore(c, ns)
	plant(t, st, "alice", Person{State: Reserved})
	u := raw(t, c, "alice")
	require.NoError(t, unstructured.SetNestedField(u.Object, int64(7), "status", "ownerHash"))
	_, err := c.Resource(GVR).Namespace(ns).Update(t.Context(), u, metav1Update)
	require.NoError(t, err)
	o, err := (&Blocker{Store: st}).Owner(t.Context(), "alice")
	require.NoError(t, err)
	assert.True(t, o.Known())
	deleted, err := st.DeleteReserved(t.Context(), "alice", "")
	require.NoError(t, err)
	assert.False(t, deleted)
}

// NoteOwner: with keep always, a missing object too; without, only where an owner
// is noted already; never when the caller says the name isn't ready for it. The
// account follows, when the object has one.
func TestNoteOwner(t *testing.T) {
	ready := func(*Person) error { return nil }
	want := storage.OwnerHash("alice", claimOf("2"))
	for name, tc := range map[string]struct {
		there *Person
		keep  bool
		want  string
	}{
		"on, missing":   {nil, true, want},
		"on, no owner":  {&Person{State: Active}, true, want},
		"on, an owner":  {&Person{State: Active, OwnerHash: "old"}, true, want},
		"off, missing":  {nil, false, ""},
		"off, no owner": {&Person{State: Active}, false, ""},
		"off, an owner": {&Person{State: Active, OwnerHash: "old"}, false, want},
	} {
		st, _ := realStore()
		if tc.there != nil {
			plant(t, st, "alice", *tc.there)
		}
		changed, err := NoteOwner(t.Context(), st, "alice", claimOf("2"), "2026-12-14T10:00:00Z", tc.keep, ready)
		require.NoError(t, err, name)
		assert.Equal(t, tc.want != "", changed, name)
		assert.Equal(t, tc.want, ownerOn(t, st, "alice"), name)
		if p, _ := st.Get(t.Context(), "alice"); tc.want != "" {
			assert.Equal(t, "2026-12-14T10:00:00Z", p.ValidAfter, name)
		}
		changed, err = NoteOwner(t.Context(), st, "alice", claimOf("2"), "2026-12-14T10:00:00Z", tc.keep, ready)
		require.NoError(t, err, name)
		assert.False(t, changed, name+": again")
	}
	st, c := realStore()
	plant(t, st, "alice", Person{State: Active, OwnerHash: "old", Account: AccountOf(claimOf("1"))})
	n := writes(c)
	no := errors.New("not ready")
	changed, err := NoteOwner(t.Context(), st, "alice", claimOf("2"), "2026-12-14T10:00:00Z", true, func(*Person) error { return no })
	require.ErrorIs(t, err, no)
	assert.False(t, changed)
	assert.Equal(t, n, writes(c))
	_, err = NoteOwner(t.Context(), st, "alice", claimOf("2"), "2026-12-14T10:00:00Z", true, ready)
	require.NoError(t, err)
	p, err := st.Get(t.Context(), "alice")
	require.NoError(t, err)
	assert.Equal(t, AccountOf(claimOf("2")), p.Account)
}

// dropsOwner is a cluster whose Person kind doesn't know the field.
type dropsOwner struct{ Store }

func (d dropsOwner) Upsert(ctx context.Context, username string, apply func(*Person) *Person) error {
	return d.Store.Upsert(ctx, username, func(cur *Person) *Person {
		next := apply(cur)
		if next == nil {
			return nil
		}
		c := *next
		c.OwnerHash = ""
		return &c
	})
}

// A Person kind that drops the field is said at every pass, and costs one write a
// pass, not one for each person.
func TestReconcileSaysThatTheOwnerIsDropped(t *testing.T) {
	st, c := realStore()
	var secs []*corev1.Secret
	for _, u := range []string{"alice", "bob", "carol"} {
		secs = append(secs, sessionSecret(u+"-clientconfig", u, "oidc", humanGroups, "2026-12-23T12:00:00Z"))
	}
	o := reconcileOpts(dropsOwner{st}, secretClient(t, secs...))
	o.KeepOwner = true
	var logs logBuf
	o.Log = zerolog.New(&logs)
	res, err := Reconcile(t.Context(), o)
	require.NoError(t, err)
	assert.Equal(t, ReconcileResult{Sessions: 3, Written: 3, OwnerDropped: true}, res, "the rest of the object is written all the same")
	assert.Equal(t, 1, strings.Count(logs.String(), "authn-crds"), logs.String())
	for _, s := range []string{"alice", "bob", "carol", "sub-"} {
		assert.NotContains(t, logs.String(), s)
	}
	before := writes(c)
	res, err = Reconcile(t.Context(), o)
	require.NoError(t, err)
	assert.Equal(t, ReconcileResult{Sessions: 3, Written: 1, OwnerDropped: true}, res)
	assert.Equal(t, before+1, writes(c))
	assert.Equal(t, 2, strings.Count(logs.String(), "authn-crds"), "at every pass")

	o.Store = st
	res, err = Reconcile(t.Context(), o)
	require.NoError(t, err)
	assert.Equal(t, ReconcileResult{Sessions: 3, Written: 3}, res, "with the field known")
	assert.Equal(t, 2, strings.Count(logs.String(), "authn-crds"))
}
