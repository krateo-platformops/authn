package people

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"
)

const ns = "people"

var (
	metav1Get    = metav1.GetOptions{}
	metav1Update = metav1.UpdateOptions{}
)

func newClient(objs ...runtime.Object) *dynfake.FakeDynamicClient {
	return dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{GVR: "PersonList"}, objs...)
}

func raw(t *testing.T, c *dynfake.FakeDynamicClient, username string) *unstructured.Unstructured {
	t.Helper()
	u, err := c.Resource(GVR).Namespace(ns).Get(context.Background(), Name(username), metav1Get)
	require.NoError(t, err)
	return u
}

func TestNameIsTheSignInTimesDerivation(t *testing.T) {
	// first 16 hex characters of the SHA-256 of the exact username
	assert.Equal(t, "person-2bd806c97f0e00af", Name("alice"))
	assert.NotEqual(t, Name("alice"), Name("Alice"), "the exact username, case included")
	assert.Len(t, Name("a"), len(NamePrefix)+16)
}

func TestStampIsWholeSecondsUTC(t *testing.T) {
	assert.Equal(t, "2026-12-23T09:00:05Z", Stamp(time.Date(2026, 12, 23, 10, 0, 5, 999, time.FixedZone("x", 3600))))
	assert.Equal(t, "", Stamp(time.Time{}))
}

// A write is one object, with its labels and its status together.
//
// okf-feature: person-objects
func TestUpsertWritesLabelsAndStatusInOneObject(t *testing.T) {
	c := newClient()
	st := NewStore(c, ns)
	require.NoError(t, st.Upsert(context.Background(), "alice", func(cur *Person) *Person {
		assert.Nil(t, cur)
		return &Person{State: Active, Strategy: "oidc", Principal: "human", CredentialUntil: "2026-12-23T11:00:00Z"}
	}))

	u := raw(t, c, "alice")
	assert.Equal(t, "Person", u.GetKind())
	assert.Equal(t, "person.authn.krateo.io/v1alpha1", u.GetAPIVersion())
	assert.Equal(t, ns, u.GetNamespace())
	assert.Equal(t, "Active", u.GetLabels()[StateLabel])
	assert.Equal(t, "alice", u.GetLabels()[UsernameLabel])
	spec, _, _ := unstructured.NestedMap(u.Object, "spec")
	assert.Equal(t, map[string]any{"username": "alice"}, spec)
	status, _, _ := unstructured.NestedMap(u.Object, "status")
	assert.Equal(t, map[string]any{"state": "Active", "strategy": "oidc", "principal": "human", "credentialUntil": "2026-12-23T11:00:00Z"}, status,
		"nothing else: no groups, no last sign-in, no address")

	got, err := st.Get(context.Background(), "alice")
	require.NoError(t, err)
	assert.Equal(t, "alice", got.Username)
	assert.Equal(t, Active, got.State)
}

func TestGetOfAMissingObjectIsNilNotAnError(t *testing.T) {
	got, err := NewStore(newClient(), ns).Get(context.Background(), "nobody")
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestUpsertThatReturnsNilWritesNothing(t *testing.T) {
	c := newClient()
	require.NoError(t, NewStore(c, ns).Upsert(context.Background(), "alice", func(*Person) *Person { return nil }))
	for _, a := range c.Actions() {
		assert.NotContains(t, []string{"create", "update"}, a.GetVerb())
	}
}

// A hash collision: another username's object is never written.
func TestUpsertNeverWritesAnotherUsernamesObject(t *testing.T) {
	c := newClient()
	st := NewStore(c, ns)
	require.NoError(t, st.Upsert(context.Background(), "alice", func(*Person) *Person { return &Person{State: Active} }))
	u := raw(t, c, "alice")
	require.NoError(t, unstructured.SetNestedField(u.Object, "mallory", "spec", "username"))
	_, err := c.Resource(GVR).Namespace(ns).Update(context.Background(), u, metav1Update)
	require.NoError(t, err)

	err = st.Upsert(context.Background(), "alice", func(*Person) *Person { return &Person{State: Active} })
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrNameHeld))
	assert.NotContains(t, err.Error(), "mallory")
	assert.NotContains(t, err.Error(), "alice")
}

// A conflict is retried from a fresh read, up to MaxConflicts; a create that
// lost the race to another sign-in becomes an update.
func TestUpsertRetriesOnConflict(t *testing.T) {
	c := newClient()
	st := NewStore(c, ns)
	conflicts := 2
	c.PrependReactor("update", "people", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if conflicts > 0 {
			conflicts--
			return true, nil, apierrors.NewConflict(GVR.GroupResource(), "x", errors.New("changed"))
		}
		return false, nil, nil
	})
	require.NoError(t, st.Upsert(context.Background(), "alice", func(*Person) *Person { return &Person{State: Active} }))
	calls := 0
	require.NoError(t, st.Upsert(context.Background(), "alice", func(cur *Person) *Person {
		calls++
		next := *cur
		next.StepUpUntil = "2026-12-23T11:00:00Z"
		return &next
	}))
	assert.Equal(t, 3, calls, "two conflicts, then it wrote")
	got, _ := st.Get(context.Background(), "alice")
	assert.Equal(t, "2026-12-23T11:00:00Z", got.StepUpUntil)

	conflicts = 100
	err := st.Upsert(context.Background(), "alice", func(cur *Person) *Person { return cur })
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrChanged))
}

func TestUpsertCreateThatLostTheRaceBecomesAnUpdate(t *testing.T) {
	c := newClient()
	st := NewStore(c, ns)
	raced := false
	c.PrependReactor("create", "people", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if raced {
			return false, nil, nil
		}
		raced = true
		// Another sign-in creates it first.
		other := toObject(ns, Name("alice"), &Person{Username: "alice", State: Active, Strategy: "ldap"}, nil)
		_ = c.Tracker().Create(GVR, other, ns)
		return true, nil, apierrors.NewAlreadyExists(GVR.GroupResource(), Name("alice"))
	})
	var seen []*Person
	require.NoError(t, st.Upsert(context.Background(), "alice", func(cur *Person) *Person {
		seen = append(seen, cur)
		return &Person{State: Active, Strategy: "oidc"}
	}))
	require.Len(t, seen, 2)
	assert.Nil(t, seen[0])
	require.NotNil(t, seen[1], "the second pass read the object the other sign-in made")
	got, _ := st.Get(context.Background(), "alice")
	assert.Equal(t, "oidc", got.Strategy)
}

func TestDeleteReservedDeletesOnlyAReservation(t *testing.T) {
	c := newClient()
	st := NewStore(c, ns)
	for name, state := range map[string]State{"r": Reserved, "a": Active, "b": Blocked} {
		require.NoError(t, st.Upsert(context.Background(), name, func(*Person) *Person { return &Person{State: state} }))
	}
	ok, err := st.DeleteReserved(context.Background(), "r", "")
	require.NoError(t, err)
	assert.True(t, ok)
	for _, name := range []string{"a", "b"} {
		ok, err := st.DeleteReserved(context.Background(), name, "")
		require.NoError(t, err)
		assert.False(t, ok, name+" is left alone")
		got, _ := st.Get(context.Background(), name)
		assert.NotNil(t, got)
	}
	got, _ := st.Get(context.Background(), "r")
	assert.Nil(t, got)
	ok, err = st.DeleteReserved(context.Background(), "missing", "")
	require.NoError(t, err)
	assert.False(t, ok)
}

// The delete carries the uid and the resourceVersion it read, so a sign-in
// that wrote in between wins.
func TestDeleteReservedCarriesPreconditions(t *testing.T) {
	c := newClient()
	st := NewStore(c, ns)
	require.NoError(t, st.Upsert(context.Background(), "r", func(*Person) *Person { return &Person{State: Reserved} }))
	u := raw(t, c, "r")
	u.SetUID("uid-1")
	_, err := c.Resource(GVR).Namespace(ns).Update(context.Background(), u, metav1Update)
	require.NoError(t, err)

	var pre *struct{ uid, rv string }
	c.PrependReactor("delete", "people", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if d, ok := a.(k8stesting.DeleteActionImpl); ok {
			p := d.GetDeleteOptions().Preconditions
			require.NotNil(t, p)
			pre = &struct{ uid, rv string }{string(*p.UID), *p.ResourceVersion}
		}
		return false, nil, nil
	})
	ok, err := st.DeleteReserved(context.Background(), "r", "")
	require.NoError(t, err)
	assert.True(t, ok)
	require.NotNil(t, pre)
	assert.Equal(t, "uid-1", pre.uid)
}

func TestDeleteReservedLostRaceDecidesAgain(t *testing.T) {
	c := newClient()
	st := NewStore(c, ns)
	require.NoError(t, st.Upsert(context.Background(), "r", func(*Person) *Person { return &Person{State: Reserved} }))
	first := true
	c.PrependReactor("delete", "people", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if first {
			first = false
			// The person signs in between the read and the delete.
			u, err := c.Tracker().Get(GVR, ns, Name("r"))
			require.NoError(t, err)
			uu := u.(*unstructured.Unstructured).DeepCopy()
			uu.SetLabels(map[string]string{StateLabel: "Active"})
			require.NoError(t, unstructured.SetNestedField(uu.Object, "Active", "status", "state"))
			require.NoError(t, c.Tracker().Update(GVR, uu, ns))
			return true, nil, apierrors.NewConflict(GVR.GroupResource(), "x", errors.New("changed"))
		}
		return false, nil, nil
	})
	ok, err := st.DeleteReserved(context.Background(), "r", "")
	require.NoError(t, err)
	assert.False(t, ok, "it is Active now: not deleted")
	got, _ := st.Get(context.Background(), "r")
	require.NotNil(t, got)
	assert.Equal(t, Active, got.State)
}

type fixedStore struct {
	mu   sync.Mutex
	err  error
	hold time.Duration
	cur  *Person
}

func (s *fixedStore) Get(context.Context, string) (*Person, error) { return s.cur, nil }
func (s *fixedStore) Upsert(ctx context.Context, _ string, apply func(*Person) *Person) error {
	if s.hold > 0 {
		select {
		case <-time.After(s.hold):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if s.err != nil {
		return s.err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := apply(s.cur); n != nil {
		s.cur = n
	}
	return nil
}
func (s *fixedStore) DeleteReserved(context.Context, string, string) (bool, error) {
	return false, s.err
}
func (s *fixedStore) List(context.Context) ([]Person, error) { return nil, nil }

// never is an After that does not fire: no retry runs in a test that is not about them.
func never(time.Duration) <-chan time.Time { return nil }

func TestRecorderSignInKeepsABlockedPerson(t *testing.T) {
	s := &fixedStore{cur: &Person{Username: "alice", State: Blocked, ValidAfter: "2026-12-23T10:00:00Z", StepUpUntil: "2026-12-23T10:30:00Z"}}
	r := &Recorder{Store: s}
	r.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), nil, "")
	assert.Equal(t, Blocked, s.cur.State, "never overwritten")
	assert.Equal(t, "2026-12-23T10:00:00Z", s.cur.ValidAfter)
	assert.Equal(t, "2026-12-23T10:30:00Z", s.cur.StepUpUntil, "a sign-in leaves the step-up's time")
	assert.Equal(t, "2026-12-23T12:00:00Z", s.cur.CredentialUntil)
}

// okf-feature: person-objects
func TestRecorderSignInOfANewPersonIsActive(t *testing.T) {
	s := &fixedStore{}
	r := &Recorder{Store: s}
	r.SignedIn(context.Background(), "alice", "ldap", "human", signedIn, time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC), nil, "")
	assert.Equal(t, Person{State: Active, Strategy: "ldap", Principal: "human", CredentialUntil: "2026-12-23T12:00:00Z", SignInEnded: EndedNo}, *s.cur)
}

// okf-feature: person-objects
func TestRecorderStepUp(t *testing.T) {
	until := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	t.Run("a person with no object is Active", func(t *testing.T) {
		s := &fixedStore{}
		(&Recorder{Store: s}).SteppedUp(context.Background(), "alice", "oidc", "human", until)
		assert.Equal(t, Active, s.cur.State)
		assert.Equal(t, "2026-12-23T12:00:00Z", s.cur.StepUpUntil)
		assert.Empty(t, s.cur.CredentialUntil)
	})
	t.Run("a reservation that steps up has signed in", func(t *testing.T) {
		s := &fixedStore{cur: &Person{State: Reserved}}
		(&Recorder{Store: s}).SteppedUp(context.Background(), "alice", "oidc", "human", until)
		assert.Equal(t, Active, s.cur.State)
	})
	t.Run("a blocked person stays blocked", func(t *testing.T) {
		s := &fixedStore{cur: &Person{State: Blocked, CredentialUntil: "2026-12-23T11:00:00Z"}}
		(&Recorder{Store: s}).SteppedUp(context.Background(), "alice", "oidc", "human", until)
		assert.Equal(t, Blocked, s.cur.State)
		assert.Equal(t, "2026-12-23T11:00:00Z", s.cur.CredentialUntil)
	})
}

func TestRecorderReservedCreatesOnlyWhenMissing(t *testing.T) {
	s := &fixedStore{}
	r := &Recorder{Store: s}
	r.Reserved(context.Background(), "alice", "")
	assert.Equal(t, Reserved, s.cur.State)

	for _, st := range []State{Active, Blocked} {
		s := &fixedStore{cur: &Person{State: st}}
		(&Recorder{Store: s}).Reserved(context.Background(), "alice", "")
		assert.Equal(t, st, s.cur.State, "an object that exists is never touched by a reserve")
	}
}

// A failure never escapes, is logged without a name, and once a minute at most.
func TestRecorderFailureIsLoggedOncePerMinuteAndNamesNobody(t *testing.T) {
	var lines []string
	hook := zerolog.HookFunc(func(e *zerolog.Event, level zerolog.Level, msg string) { lines = append(lines, msg) })
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	s := &fixedStore{err: errors.New("boom alice")}
	r := &Recorder{Store: s, Log: zerolog.New(zerolog.Nop()).Hook(hook), Now: func() time.Time { return now }, After: never}
	for i := 0; i < 5; i++ {
		r.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, now, nil, "")
	}
	assert.Len(t, lines, 1)
	now = now.Add(61 * time.Second)
	_ = r.Released(context.Background(), "alice", "")
	assert.Len(t, lines, 2)
}

// A stalled apiserver costs a sign-in two seconds at most.
func TestRecorderNeverWaitsMoreThanTheDeadline(t *testing.T) {
	s := &fixedStore{hold: time.Minute}
	r := &Recorder{Store: s, After: never}
	start := time.Now()
	r.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, time.Now(), nil, "")
	elapsed := time.Since(start)
	assert.GreaterOrEqual(t, elapsed, Deadline-100*time.Millisecond)
	assert.Less(t, elapsed, Deadline+time.Second)
}

func TestNilRecorderRecordsNothing(t *testing.T) {
	var r *Recorder
	r.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, time.Now(), nil, "")
	r.SteppedUp(context.Background(), "alice", "oidc", "human", time.Now())
	r.Reserved(context.Background(), "alice", "")
	_ = r.Released(context.Background(), "alice", "")
	(&Recorder{}).SignedIn(context.Background(), "alice", "oidc", "human", signedIn, time.Now(), nil, "")
}
