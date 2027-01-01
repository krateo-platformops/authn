package people

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/people/peopletest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes/fake"
)

const retiredAt = "2027-01-01T10:00:00Z"

// retiredStore holds alice, retired; the function returns the object as stored.
func retiredStore(t *testing.T) (Store, func() map[string]any, *fakeStoreClient) {
	t.Helper()
	c := newClient()
	st := NewStore(c, ns)
	require.NoError(t, st.Upsert(context.Background(), "alice", func(*Person) *Person { return &Person{State: Blocked, RetiredAt: retiredAt} }))
	return st, func() map[string]any { return raw(t, c, "alice").Object }, &fakeStoreClient{c}
}

func TestARetiredObjectIsReadAndWritten(t *testing.T) {
	st, object, _ := retiredStore(t)
	assert.Equal(t, map[string]any{"state": "Blocked", "retiredAt": retiredAt}, object()["status"])
	p, err := st.Get(t.Context(), "alice")
	require.NoError(t, err)
	assert.True(t, p.Retired())
	assert.False(t, (*Person)(nil).Retired())
	assert.False(t, (&Person{State: Blocked}).Retired())

	// A value that isn't a time is a retired one all the same.
	c := newClient()
	st = NewStore(c, ns)
	require.NoError(t, st.Upsert(t.Context(), "bob", func(*Person) *Person { return &Person{State: Blocked} }))
	u := raw(t, c, "bob")
	require.NoError(t, unstructured.SetNestedField(u.Object, true, "status", "retiredAt"))
	_, err = c.Resource(GVR).Namespace(ns).Update(t.Context(), u, metav1Update)
	require.NoError(t, err)
	p, err = st.Get(t.Context(), "bob")
	require.NoError(t, err)
	assert.True(t, p.Retired())
}

// Whatever writes a Person leaves a retired one exactly as it is.
func TestNothingChangesARetiredObject(t *testing.T) {
	later := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	for name, do := range map[string]func(ctx context.Context, st Store) error{
		"sign-in": func(ctx context.Context, st Store) error {
			r := &Recorder{Store: st, Log: zerolog.Nop(), IncludeGroups: true, IncludeAccount: true, Delays: []time.Duration{0}}
			r.SignedIn(ctx, "alice", "oidc", "human", later, later, []string{"devs"}, storage.EncodeClaim(storage.StrategyOIDC, "idp", "1"))
			assert.Zero(t, r.Pending(), "and nothing waits to be tried again")
			return nil
		},
		"step-up": func(ctx context.Context, st Store) error {
			(&Recorder{Store: st, Log: zerolog.Nop()}).SteppedUp(ctx, "alice", "oidc", "human", later)
			return nil
		},
		"reserve": func(ctx context.Context, st Store) error {
			(&Recorder{Store: st, Log: zerolog.Nop()}).Reserved(ctx, "alice", "")
			return nil
		},
		"release": func(ctx context.Context, st Store) error {
			require.NoError(t, (&Recorder{Store: st, Log: zerolog.Nop()}).Released(ctx, "alice", ""))
			return nil
		},
		"block": func(ctx context.Context, st Store) error {
			changed, already, err := Block(ctx, st, "alice", Stamp(later))
			assert.False(t, changed)
			assert.True(t, already)
			return err
		},
		"valid-after": func(ctx context.Context, st Store) error { return NoteValidAfter(ctx, st, "alice", Stamp(later), true) },
		"unblock": func(ctx context.Context, st Store) error {
			changed, err := Unblock(ctx, st, "alice", false, false)
			assert.False(t, changed)
			assert.ErrorIs(t, err, ErrRetired)
			return nil
		},
		"any other write": func(ctx context.Context, st Store) error {
			err := st.Upsert(ctx, "alice", func(*Person) *Person { t.Error("asked for the next content"); return &Person{State: Active} })
			require.ErrorIs(t, err, ErrRetired)
			assert.NotContains(t, err.Error(), "alice")
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			st, object, c := retiredStore(t)
			before, n := object(), writes(c)
			require.NoError(t, do(t.Context(), st))
			assert.Equal(t, before, object())
			assert.Equal(t, n, writes(c))
		})
	}

	// Not even one that says Reserved as well is deleted.
	st, _ := realStore()
	require.NoError(t, st.Upsert(t.Context(), "bob", func(*Person) *Person { return &Person{State: Reserved, RetiredAt: retiredAt} }))
	deleted, err := st.DeleteReserved(t.Context(), "bob", "")
	require.NoError(t, err)
	assert.False(t, deleted)
}

// activeList lists alice as she was before the retire.
type activeList struct{ Store }

func (activeList) List(context.Context) ([]Person, error) {
	return []Person{{Username: "alice", State: Active}}, nil
}

// The reconcile leaves a retired object as it is: without a Secret, and with a
// session or a reservation that turned up again. The Secret gets the block.
func TestReconcileLeavesARetiredObjectAlone(t *testing.T) {
	session := sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2027-12-23T12:00:00Z")
	blocked := session.DeepCopy()
	blocked.Annotations[storage.BlockedAnnotation] = blockedAt
	for name, kc := range map[string]*fake.Clientset{
		"no Secret": fake.NewSimpleClientset(), "a session": fake.NewSimpleClientset(session.DeepCopy()),
		"a blocked session": fake.NewSimpleClientset(blocked), "a reservation": fake.NewSimpleClientset(reservation("alice")),
	} {
		t.Run(name, func(t *testing.T) {
			st, object, c := retiredStore(t)
			before, n := object(), writes(c)
			for range 2 {
				res, err := Reconcile(t.Context(), reconcileOpts(st, kc))
				require.NoError(t, err)
				assert.Zero(t, res.Written)
				assert.Zero(t, res.Deleted)
				assert.Zero(t, res.Failed)
			}
			assert.Equal(t, before, object())
			assert.Equal(t, n, writes(c))
			list, err := kc.CoreV1().Secrets("krateo-system").List(t.Context(), metav1.ListOptions{})
			require.NoError(t, err)
			for _, s := range list.Items {
				assert.NotEmpty(t, s.Annotations[storage.BlockedAnnotation])
			}
		})
	}

	// Retired after the pass listed the objects: no write, and no failure.
	st, object, _ := retiredStore(t)
	before := object()
	res, err := Reconcile(t.Context(), reconcileOpts(activeList{Store: st}, fake.NewSimpleClientset(session)))
	require.NoError(t, err)
	assert.Zero(t, res.Failed)
	assert.Zero(t, res.Written)
	assert.Equal(t, before, object())
}

// The two questions, for a person and for a service.
func TestStateOfARetiredName(t *testing.T) {
	st := storeOf("bob")
	st.objs["alice"] = &Person{Username: "alice", State: Blocked, RetiredAt: retiredAt}
	st.objs["carol"] = &Person{Username: "carol", State: Active}
	b := &Blocker{Store: st, Log: zerolog.Nop()}
	for username, want := range map[string][2]bool{"alice": {true, true}, "bob": {true, false}, "carol": {false, false}, "nobody": {false, false}} {
		blocked, retired, err := b.State(t.Context(), username)
		require.NoError(t, err)
		assert.Equal(t, want, [2]bool{blocked, retired}, username)
		blocked, err = b.Blocked(t.Context(), username)
		require.NoError(t, err)
		assert.Equal(t, want[0], blocked, username)
		retired, err = b.Retired(t.Context(), username)
		require.NoError(t, err)
		assert.Equal(t, want[1], retired, username)
	}
	st = newMemStore()
	st.getErr = []error{errors.New("boom"), errors.New("boom")}
	_, err := (&Blocker{Store: st, Log: zerolog.Nop()}).Retired(t.Context(), "alice")
	require.Error(t, err, "nobody can tell")
	retired, err := (*Blocker)(nil).Retired(t.Context(), "alice")
	require.NoError(t, err)
	assert.False(t, retired)
}

// A retired name isn't in the list of blocked people, and is taken off it.
func TestTheListLeavesOutARetiredName(t *testing.T) {
	st := storeOf("bob")
	st.objs["alice"] = &Person{Username: "alice", State: Blocked, RetiredAt: retiredAt}
	api := &peopletest.ListAPI{}
	l := listOf(api, st)
	want := map[string]string{"bob": blockedAt}
	_, err := l.Compare(t.Context(), true)
	require.NoError(t, err)
	assert.Equal(t, want, api.Entries())
	api.Set(map[string]string{"alice": blockedAt, "bob": blockedAt})
	require.NoError(t, l.Follow(t.Context(), "alice", listT0))
	assert.Equal(t, want, api.Entries())
	api.Set(map[string]string{"alice": blockedAt, "bob": blockedAt})
	_, err = l.Compare(t.Context(), true)
	require.NoError(t, err)
	assert.Equal(t, want, api.Entries())
}
