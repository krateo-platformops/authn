package people

import (
	"context"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const blockedAt = "2026-12-23T10:00:00Z"

// The Person object of a blocked person is deleted by mistake: the reconcile
// creates it again from the session Secret, Blocked and never Active.
func TestReconcileBringsADeletedBlockedObjectBackBlocked(t *testing.T) {
	st, _ := realStore()
	sec := sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z")
	sec.Annotations[storage.BlockedAnnotation] = blockedAt
	kc := fake.NewSimpleClientset(sec)
	res, err := Reconcile(context.Background(), reconcileOpts(st, kc))
	require.NoError(t, err)
	assert.Equal(t, 1, res.Written)
	got, _ := st.Get(context.Background(), "alice")
	require.NotNil(t, got)
	assert.Equal(t, Blocked, got.State)
	assert.Equal(t, 0, res.Annotated)
}

// The annotation and the object contradict each other, in both directions:
// the Secret's block makes an Active object Blocked; an object Blocked on a
// Secret without the annotation gives the Secret the annotation. Blocked wins.
func TestAnnotationAndObjectContradictEachOther(t *testing.T) {
	ctx := context.Background()
	// 1. Secret says blocked, object says Active.
	st, _ := realStore()
	require.NoError(t, st.Upsert(ctx, "alice", func(*Person) *Person { return &Person{State: Active, Strategy: "oidc", Principal: "human"} }))
	sec := sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z")
	sec.Annotations[storage.BlockedAnnotation] = blockedAt
	_, err := Reconcile(ctx, reconcileOpts(st, fake.NewSimpleClientset(sec)))
	require.NoError(t, err)
	got, _ := st.Get(ctx, "alice")
	assert.Equal(t, Blocked, got.State)

	// 2. Object says Blocked, Secrets (two names) say nothing: both get it.
	st, _ = realStore()
	require.NoError(t, st.Upsert(ctx, "bob", func(*Person) *Person { return &Person{State: Blocked} }))
	exact := sessionSecret("bob-clientconfig", "bob", "oidc", humanGroups, "2026-12-23T12:00:00Z")
	legacy := sessionSecret("bob-clientconfig", "bob", "oidc", humanGroups, "2026-12-23T12:00:00Z")
	legacy.Name = "other-bob-clientconfig"
	kc := fake.NewSimpleClientset(exact, legacy)
	res, err := Reconcile(ctx, reconcileOpts(st, kc))
	require.NoError(t, err)
	assert.Equal(t, 2, res.Annotated)
	for _, n := range []string{"bob-clientconfig", "other-bob-clientconfig"} {
		s, err := kc.CoreV1().Secrets("krateo-system").Get(ctx, n, metav1.GetOptions{})
		require.NoError(t, err)
		assert.NotEmpty(t, s.Annotations[storage.BlockedAnnotation], n)
		assert.Equal(t, endpoints.ValidAfterCurrent, endpoints.CheckValidAfter(s, time.Now().Add(3*time.Second)), n)
		assert.Equal(t, endpoints.ValidAfterEnded, endpoints.CheckValidAfter(s, time.Now().Add(-time.Second)), "%s: a token issued before the block", n)
	}
	got, _ = st.Get(ctx, "bob")
	assert.Equal(t, Blocked, got.State, "the object stays")

	// 3. An object Active on an unannotated Secret: nothing is added to the Secret.
	st, _ = realStore()
	kc = fake.NewSimpleClientset(sessionSecret("carol-clientconfig", "carol", "oidc", humanGroups, "2026-12-23T12:00:00Z"))
	res, err = Reconcile(ctx, reconcileOpts(st, kc))
	require.NoError(t, err)
	assert.Equal(t, 0, res.Annotated)
	s, _ := kc.CoreV1().Secrets("krateo-system").Get(ctx, "carol-clientconfig", metav1.GetOptions{})
	assert.Empty(t, s.Annotations[storage.BlockedAnnotation])
	assert.Empty(t, s.Annotations[endpoints.ValidAfterAnnotation])

	// A second pass after 2 writes nothing more.
	res, err = Reconcile(ctx, reconcileOpts(st, kc))
	require.NoError(t, err)
	assert.Equal(t, 0, res.Written+res.Annotated)
}

// A blocked reservation is no plain reservation: its object is Blocked, never
// Reserved, and a Reserved object whose reservation is blocked is not deleted.
func TestABlockedReservationMakesABlockedObjectAndKeepsIt(t *testing.T) {
	ctx := context.Background()
	st, _ := realStore()
	res0 := reservation("dave")
	res0.Annotations[storage.BlockedAnnotation] = blockedAt
	require.False(t, storage.IsReservation(res0))
	require.NoError(t, st.Upsert(ctx, "dave", func(*Person) *Person { return &Person{State: Reserved} }))
	kc := fake.NewSimpleClientset(res0)
	res, err := Reconcile(ctx, reconcileOpts(st, kc))
	require.NoError(t, err)
	assert.Equal(t, 0, res.Deleted)
	got, _ := st.Get(ctx, "dave")
	require.NotNil(t, got)
	assert.Equal(t, Blocked, got.State)

	// A plain reservation whose object is Blocked gets the annotation.
	st, _ = realStore()
	require.NoError(t, st.Upsert(ctx, "erin", func(*Person) *Person { return &Person{State: Blocked} }))
	kc = fake.NewSimpleClientset(reservation("erin"))
	res, err = Reconcile(ctx, reconcileOpts(st, kc))
	require.NoError(t, err)
	assert.Equal(t, 1, res.Annotated)
	s, _ := kc.CoreV1().Secrets("krateo-system").Get(ctx, "erin-clientconfig", metav1.GetOptions{})
	assert.NotEmpty(t, s.Annotations[storage.BlockedAnnotation])
	assert.Empty(t, s.Annotations[endpoints.ValidAfterAnnotation], "a reservation has no sign-in to end")
}

// An unblock that ran after the reconcile listed the objects and the Secrets:
// what the lists say is old, and the reconcile doesn't write the block back,
// neither on the object nor on the Secret.
func TestReconcileDoesNotBringALiftedBlockBack(t *testing.T) {
	ctx := context.Background()

	// 1. The listed Secret carries the block; by the write it no longer does.
	st, _ := realStore()
	require.NoError(t, st.Upsert(ctx, "alice", func(*Person) *Person { return &Person{State: Active, Strategy: "oidc", Principal: "human"} }))
	sec := sessionSecret("alice-clientconfig", "alice", "oidc", humanGroups, "2026-12-23T12:00:00Z")
	kc := fake.NewSimpleClientset(sec)
	kc.PrependReactor("list", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		old := sec.DeepCopy()
		old.Annotations[storage.BlockedAnnotation] = blockedAt
		return true, &corev1.SecretList{Items: []corev1.Secret{*old}}, nil
	})
	_, err := Reconcile(ctx, reconcileOpts(st, kc))
	require.NoError(t, err)
	got, _ := st.Get(ctx, "alice")
	assert.Equal(t, Active, got.State)

	// 2. The listed object is Blocked; by the write it no longer is.
	base, _ := realStore()
	require.NoError(t, base.Upsert(ctx, "bob", func(*Person) *Person { return &Person{State: Active, Strategy: "oidc", Principal: "human"} }))
	kc = fake.NewSimpleClientset(sessionSecret("bob-clientconfig", "bob", "oidc", humanGroups, "2026-12-23T12:00:00Z"))
	res, err := Reconcile(ctx, reconcileOpts(staleList{Store: base, username: "bob"}, kc))
	require.NoError(t, err)
	assert.Equal(t, 0, res.Annotated)
	s, _ := kc.CoreV1().Secrets("krateo-system").Get(ctx, "bob-clientconfig", metav1.GetOptions{})
	assert.Empty(t, s.Annotations[storage.BlockedAnnotation])
}

// staleList is a Store whose List still says username is Blocked.
type staleList struct {
	Store
	username string
}

func (s staleList) List(context.Context) ([]Person, error) {
	return []Person{{Username: s.username, State: Blocked}}, nil
}

// The valid-after that comes with the block never moves back, and one that
// can't be read stays: it refuses every token already. The passes come to rest.
func TestTheBlockFromTheObjectKeepsALaterValidAfter(t *testing.T) {
	ctx := context.Background()
	later := endpoints.FormatValidAfter(time.Now().Add(time.Hour))
	for name, c := range map[string]struct{ have, want string }{
		"later":      {later, later},
		"unreadable": {"soon", "soon"},
	} {
		st, _ := realStore()
		require.NoError(t, st.Upsert(ctx, "bob", func(*Person) *Person { return &Person{State: Blocked} }))
		sec := sessionSecret("bob-clientconfig", "bob", "oidc", humanGroups, "2026-12-23T12:00:00Z")
		sec.Annotations[endpoints.ValidAfterAnnotation] = c.have
		kc := fake.NewSimpleClientset(sec)
		res, err := Reconcile(ctx, reconcileOpts(st, kc))
		require.NoError(t, err, name)
		assert.Equal(t, 1, res.Annotated, name)
		s, err := kc.CoreV1().Secrets("krateo-system").Get(ctx, "bob-clientconfig", metav1.GetOptions{})
		require.NoError(t, err, name)
		assert.Equal(t, c.want, s.Annotations[endpoints.ValidAfterAnnotation], name)
		for i := range 3 {
			res, err = Reconcile(ctx, reconcileOpts(st, kc))
			require.NoError(t, err, name)
			if i > 0 {
				assert.Zero(t, res.Written+res.Annotated, "%s: pass %d", name, i+2)
			}
		}
	}
}
