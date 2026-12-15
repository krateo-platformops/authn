package logintimes

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/krateo-platformops/plumbing/usernames"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const ns = "logins"

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }
func (c *clock) at(s string) {
	c.t, _ = time.Parse(time.RFC3339, s)
}

// newFake is a clientset that, like the API server, gives every created object a
// UID (the owner references need the owner's).
func newFake() *fake.Clientset {
	c := fake.NewSimpleClientset()
	var n int
	var mu sync.Mutex
	c.PrependReactor("create", "*", func(a k8stesting.Action) (bool, runtime.Object, error) {
		obj := a.(k8stesting.CreateAction).GetObject()
		if m, ok := obj.(metav1.Object); ok && m.GetUID() == "" {
			mu.Lock()
			n++
			m.SetUID(types.UID(fmt.Sprintf("uid-%d", n)))
			mu.Unlock()
		}
		return false, nil, nil
	})
	return c
}

func newRecorder(c *fake.Clientset, clk *clock) *Recorder {
	return &Recorder{Client: c, Namespace: ns, Now: clk.now}
}

func times(t *testing.T, c *fake.Clientset, user string) (prev, last string) {
	t.Helper()
	cm, err := c.CoreV1().ConfigMaps(ns).Get(context.Background(), Name(user), metav1.GetOptions{})
	require.NoError(t, err)
	prev, ok := cm.Data[KeyPrevious]
	require.True(t, ok, "previousLogin is always written")
	return prev, cm.Data[KeyLast]
}

// The name is the first 16 hex characters of the SHA-256 of the username, the
// key a RESTAction computes, and is a valid object name.
func TestName(t *testing.T) {
	// echo -n alice | sha256sum
	assert.Equal(t, "login-times-2bd806c97f0e00af", Name("alice"))
	assert.Len(t, Name("a-very-long-username@example.com/with/odd:chars"), len(Prefix)+16)
}

func TestFirstLoginLeavesPreviousEmpty(t *testing.T) {
	c := newFake()
	clk := &clock{}
	clk.at("2026-12-14T10:00:00Z")
	require.NoError(t, newRecorder(c, clk).Record(context.Background(), "alice", ""))
	prev, last := times(t, c, "alice")
	assert.Equal(t, "", prev)
	assert.Equal(t, "2026-12-14T10:00:00Z", last)
}

func TestPreviousLoginRollsForward(t *testing.T) {
	c := newFake()
	clk := &clock{}
	r := newRecorder(c, clk)
	for i, at := range []string{"2026-12-14T10:00:00Z", "2026-12-14T11:30:00Z", "2026-12-15T08:00:00Z"} {
		clk.at(at)
		require.NoError(t, r.Record(context.Background(), "alice", ""), "sign-in %d", i)
	}
	prev, last := times(t, c, "alice")
	assert.Equal(t, "2026-12-14T11:30:00Z", prev)
	assert.Equal(t, "2026-12-15T08:00:00Z", last)
}

func TestPeopleAreSeparate(t *testing.T) {
	c := newFake()
	clk := &clock{}
	r := newRecorder(c, clk)
	clk.at("2026-12-14T10:00:00Z")
	require.NoError(t, r.Record(context.Background(), "alice", ""))
	clk.at("2026-12-14T12:00:00Z")
	require.NoError(t, r.Record(context.Background(), "bob", ""))
	_, aLast := times(t, c, "alice")
	bPrev, bLast := times(t, c, "bob")
	assert.Equal(t, "2026-12-14T10:00:00Z", aLast)
	assert.Equal(t, "", bPrev)
	assert.Equal(t, "2026-12-14T12:00:00Z", bLast)
}

// The person's Role and RoleBinding are made once, named by the same hash, and
// a later sign-in updates nothing it need not: no duplicates, and a drifted
// one is put right.
func TestGrantIsIdempotentAndHealsDrift(t *testing.T) {
	c := newFake()
	clk := &clock{}
	r := newRecorder(c, clk)
	clk.at("2026-12-14T10:00:00Z")
	for i := 0; i < 3; i++ {
		require.NoError(t, r.Record(context.Background(), "alice", ""))
	}
	name := Name("alice")
	roles, _ := c.RbacV1().Roles(ns).List(context.Background(), metav1.ListOptions{})
	bindings, _ := c.RbacV1().RoleBindings(ns).List(context.Background(), metav1.ListOptions{})
	require.Len(t, roles.Items, 1)
	require.Len(t, bindings.Items, 1)
	assert.Equal(t, name, roles.Items[0].Name)
	assert.Equal(t, name, bindings.Items[0].Name)
	assert.Equal(t, RoleRules(name), roles.Items[0].Rules)
	assert.Equal(t, []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "alice"}}, bindings.Items[0].Subjects)
	assert.Equal(t, rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name}, bindings.Items[0].RoleRef)

	// Someone widens the Role and rebinds it to another person: the next sign-in restores both.
	role := roles.Items[0]
	role.Rules = []rbacv1.PolicyRule{{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get", "update"}}}
	_, err := c.RbacV1().Roles(ns).Update(context.Background(), &role, metav1.UpdateOptions{})
	require.NoError(t, err)
	b := bindings.Items[0]
	b.Subjects = []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "mallory"}}
	_, err = c.RbacV1().RoleBindings(ns).Update(context.Background(), &b, metav1.UpdateOptions{})
	require.NoError(t, err)

	require.NoError(t, r.Record(context.Background(), "alice", ""))
	role2, _ := c.RbacV1().Roles(ns).Get(context.Background(), name, metav1.GetOptions{})
	b2, _ := c.RbacV1().RoleBindings(ns).Get(context.Background(), name, metav1.GetOptions{})
	assert.Equal(t, RoleRules(name), role2.Rules)
	assert.Equal(t, "alice", b2.Subjects[0].Name)
	assert.Len(t, b2.Subjects, 1)
}

// rbacAllows is a minimal evaluation of one Role's rules for a request, enough
// to state what the person may do with their object.
func rbacAllows(rules []rbacv1.PolicyRule, verb, group, resource, name string) bool {
	has := func(list []string, v string) bool {
		for _, x := range list {
			if x == v || x == "*" {
				return true
			}
		}
		return false
	}
	for _, r := range rules {
		if !has(r.Verbs, verb) || !has(r.APIGroups, group) || !has(r.Resources, resource) {
			continue
		}
		if len(r.ResourceNames) > 0 && !has(r.ResourceNames, name) {
			continue
		}
		return true
	}
	return false
}

// The person can get their object and do nothing else: not update, patch,
// delete or create it, not list or watch the namespace, not read another
// person's, not read a Secret.
func TestThePersonCanOnlyGetTheirOwnObject(t *testing.T) {
	rules := RoleRules(Name("alice"))
	own, other := Name("alice"), Name("bob")
	assert.True(t, rbacAllows(rules, "get", "", "configmaps", own))
	for _, verb := range []string{"update", "patch", "delete", "deletecollection", "create", "list", "watch", "*"} {
		assert.False(t, rbacAllows(rules, verb, "", "configmaps", own), verb)
	}
	assert.False(t, rbacAllows(rules, "get", "", "configmaps", other), "another person's")
	assert.False(t, rbacAllows(rules, "get", "", "secrets", own))
	assert.False(t, rbacAllows(rules, "get", "rbac.authorization.k8s.io", "roles", own))
}

// A write that loses a race with another sign-in is retried against the new
// version; the retries are bounded by count.
func TestConflictIsRetried(t *testing.T) {
	c := newFake()
	clk := &clock{}
	r := newRecorder(c, clk)
	clk.at("2026-12-14T10:00:00Z")
	require.NoError(t, r.Record(context.Background(), "alice", ""))

	var mu sync.Mutex
	fails := 2
	c.PrependReactor("update", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		mu.Lock()
		defer mu.Unlock()
		if fails > 0 {
			fails--
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, "x", errors.New("modified"))
		}
		return false, nil, nil
	})
	clk.at("2026-12-14T11:00:00Z")
	require.NoError(t, r.Record(context.Background(), "alice", ""))
	prev, last := times(t, c, "alice")
	assert.Equal(t, "2026-12-14T10:00:00Z", prev)
	assert.Equal(t, "2026-12-14T11:00:00Z", last)

	// Always conflicting: gives up after MaxConflicts, with an error.
	attempts := 0
	c.PrependReactor("update", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		attempts++
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, "x", errors.New("modified"))
	})
	require.Error(t, r.Record(context.Background(), "alice", ""))
	assert.Equal(t, MaxConflicts, attempts)
}

// Two first sign-ins at once: one creates, the other rolls it.
func TestFirstLoginRaceCreatesOnce(t *testing.T) {
	c := newFake()
	clk := &clock{}
	r := newRecorder(c, clk)
	clk.at("2026-12-14T10:00:00Z")
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- r.Record(context.Background(), "alice", "") }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		assert.NoError(t, err)
	}
	cms, _ := c.CoreV1().ConfigMaps(ns).List(context.Background(), metav1.ListOptions{})
	assert.Len(t, cms.Items, 1)
}

// An error carries no identity, nor the name derived from it: a log line of it
// can't name the person (logtest).
func TestErrorsNameNoOne(t *testing.T) {
	c := newFake()
	boom := func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, Name(logtest.User),
			fmt.Errorf(`User "authn" cannot do it for %s`, logtest.User))
	}
	c.PrependReactor("*", "*", boom)
	clk := &clock{}
	err := newRecorder(c, clk).Record(context.Background(), logtest.User, "")
	require.Error(t, err)
	assert.NotContains(t, err.Error(), logtest.Marker)
	assert.NotContains(t, err.Error(), Name(logtest.User))
}

func TestNilAndEmptyRecordNothing(t *testing.T) {
	var r *Recorder
	assert.NoError(t, r.Record(context.Background(), "alice", ""))
	c := newFake()
	assert.NoError(t, (&Recorder{Client: c}).Record(context.Background(), "alice", ""), "no namespace: off")
	assert.NoError(t, newRecorder(c, &clock{}).Record(context.Background(), "", ""))
	assert.Empty(t, c.Actions())
}

// Leaver flow: the three objects of a person carry the label identity lifecycle
// finds their grant by, and the ConfigMap and the Role are owned by the
// RoleBinding with blockOwnerDeletion, so deleting the binding (foreground) takes
// both with it.
func TestObjectsAreLabelledAndOwnedByTheBinding(t *testing.T) {
	c := newFake()
	clk := &clock{}
	r := newRecorder(c, clk)
	clk.at("2026-12-14T10:00:00Z")
	require.NoError(t, r.Record(context.Background(), "alice.smith", ""))
	name := Name("alice.smith")

	b, err := c.RbacV1().RoleBindings(ns).Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(t, err)
	role, _ := c.RbacV1().Roles(ns).Get(context.Background(), name, metav1.GetOptions{})
	cm, _ := c.CoreV1().ConfigMaps(ns).Get(context.Background(), name, metav1.GetOptions{})
	yes := true
	want := []metav1.OwnerReference{{APIVersion: "rbac.authorization.k8s.io/v1", Kind: "RoleBinding", Name: name, UID: b.UID, BlockOwnerDeletion: &yes}}
	require.NotEmpty(t, b.UID)
	assert.Empty(t, b.OwnerReferences, "the RoleBinding is the owner, owned by nothing")
	assert.Equal(t, want, role.OwnerReferences)
	assert.Equal(t, want, cm.OwnerReferences)
	for _, o := range []metav1.Object{b, role, cm} {
		assert.Equal(t, usernames.Bounded("alice.smith", 56), o.GetLabels()[UserLabel])
		assert.Equal(t, "alice.smith", o.GetAnnotations()[UsernameAnnotation], "the exact username")
	}
}

// The ConfigMap, the personal data, is written only after the RoleBinding exists,
// and when that can't be written nothing personal is.
func TestBindingFirstAndNothingWithoutIt(t *testing.T) {
	c := newFake()
	clk := &clock{}
	require.NoError(t, newRecorder(c, clk).Record(context.Background(), "alice", ""))
	var order []string
	for _, a := range c.Actions() {
		if a.GetVerb() == "create" {
			order = append(order, a.GetResource().Resource)
		}
	}
	assert.Equal(t, []string{"roles", "rolebindings", "configmaps"}, order, "the Role first (the API server resolves roleRef), the personal ConfigMap last")

	c2 := newFake()
	c2.PrependReactor("create", "rolebindings", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "rolebindings"}, "x", errors.New("no"))
	})
	require.Error(t, newRecorder(c2, clk).Record(context.Background(), "alice", ""))
	cms, _ := c2.CoreV1().ConfigMaps(ns).List(context.Background(), metav1.ListOptions{})
	assert.Empty(t, cms.Items)
	roles, _ := c2.RbacV1().Roles(ns).List(context.Background(), metav1.ListOptions{})
	assert.Empty(t, roles.Items, "the Role this call made is taken back: no stray object")
}

// A RoleBinding that was deleted and made again has a new UID: the dependents
// follow it on the next sign-in, so they are never owned by a binding that is gone.
func TestOwnersFollowARecreatedBinding(t *testing.T) {
	c := newFake()
	clk := &clock{}
	r := newRecorder(c, clk)
	require.NoError(t, r.Record(context.Background(), "alice", ""))
	name := Name("alice")
	require.NoError(t, c.RbacV1().RoleBindings(ns).Delete(context.Background(), name, metav1.DeleteOptions{}))
	require.NoError(t, r.Record(context.Background(), "alice", ""))
	b, _ := c.RbacV1().RoleBindings(ns).Get(context.Background(), name, metav1.GetOptions{})
	role, _ := c.RbacV1().Roles(ns).Get(context.Background(), name, metav1.GetOptions{})
	cm, _ := c.CoreV1().ConfigMaps(ns).Get(context.Background(), name, metav1.GetOptions{})
	assert.Equal(t, b.UID, role.OwnerReferences[0].UID)
	assert.Equal(t, b.UID, cm.OwnerReferences[0].UID)
}

// Objects made before owners and labels existed are brought up to date.
func TestOlderObjectsGainLabelAndOwner(t *testing.T) {
	c := newFake()
	clk := &clock{}
	name := Name("alice")
	ctx := context.Background()
	_, _ = c.CoreV1().ConfigMaps(ns).Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Data: map[string]string{KeyPrevious: "", KeyLast: "2026-12-01T00:00:00Z"}}, metav1.CreateOptions{})
	_, _ = c.RbacV1().Roles(ns).Create(ctx, &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}, Rules: RoleRules(name)}, metav1.CreateOptions{})
	_, _ = c.RbacV1().RoleBindings(ns).Create(ctx, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns},
		Subjects: []rbacv1.Subject{{Kind: "User", APIGroup: rbacv1.GroupName, Name: "alice"}},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name}}, metav1.CreateOptions{})
	clk.at("2026-12-14T10:00:00Z")
	require.NoError(t, newRecorder(c, clk).Record(ctx, "alice", ""))
	cm, _ := c.CoreV1().ConfigMaps(ns).Get(ctx, name, metav1.GetOptions{})
	role, _ := c.RbacV1().Roles(ns).Get(ctx, name, metav1.GetOptions{})
	b, _ := c.RbacV1().RoleBindings(ns).Get(ctx, name, metav1.GetOptions{})
	for _, o := range []metav1.Object{cm, role, b} {
		assert.Equal(t, "alice", o.GetLabels()[UserLabel])
		assert.Equal(t, "alice", o.GetAnnotations()[UsernameAnnotation])
	}
	assert.Len(t, cm.OwnerReferences, 1)
	assert.Len(t, role.OwnerReferences, 1)
	assert.Equal(t, "2026-12-01T00:00:00Z", cm.Data[KeyPrevious], "the history is kept")
}

// The label is usernames.Bounded(username, 56) when that is a valid label value; the
// annotation is the exact username, always. An LDAP uid like John.Smith (an uppercase
// first letter) bounds to a value starting with '-', which is no label: it is left off,
// the annotation stays, the owners still apply, and the notice names no one.
func TestLabelIsBoundedAndTheAnnotationAlwaysExact(t *testing.T) {
	for _, tc := range []struct {
		name, user string
		label      bool
	}{
		{"plain", "alice", true},
		{"with a dot", "alice.smith", true},
		{"an email-shaped name that starts lowercase", logtest.Marker + "@example.test", true},
		{"a long name", "a" + string(bytesOf('b', 100)), true},
		{"an LDAP uid with an uppercase first letter", "John.Smith", false},
		{"an LDAP uid starting with a symbol", "_svc.account", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf, log := logtest.Capture()
			c := newFake()
			r := newRecorder(c, &clock{})
			r.Log = log
			require.NoError(t, r.Record(context.Background(), tc.user, ""))
			name := Name(tc.user)
			b, _ := c.RbacV1().RoleBindings(ns).Get(context.Background(), name, metav1.GetOptions{})
			role, _ := c.RbacV1().Roles(ns).Get(context.Background(), name, metav1.GetOptions{})
			cm, _ := c.CoreV1().ConfigMaps(ns).Get(context.Background(), name, metav1.GetOptions{})
			for _, o := range []metav1.Object{b, role, cm} {
				assert.Equal(t, tc.user, o.GetAnnotations()[UsernameAnnotation], "the annotation is always the exact username")
				if tc.label {
					v := usernames.Bounded(tc.user, 56)
					assert.Equal(t, v, o.GetLabels()[UserLabel])
					assert.Empty(t, validation.IsValidLabelValue(v))
				} else {
					assert.NotContains(t, o.GetLabels(), UserLabel)
				}
			}
			assert.Len(t, cm.OwnerReferences, 1, "still owned by the binding")
			if !tc.label {
				assert.Contains(t, buf.String(), "without the user label")
			}
			logtest.NoIdentityIfAny(t, buf)
		})
	}
}

func bytesOf(c byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = c
	}
	return b
}

// Another identity under the same username does not inherit the previous
// holder's lastLogin.
func TestAnotherIdentityDoesNotInheritTheLastLogin(t *testing.T) {
	c := newFake()
	clk := &clock{}
	r := newRecorder(c, clk)
	ctx := context.Background()
	clk.at("2026-12-14T10:00:00Z")
	require.NoError(t, r.Record(ctx, "alice", "oidc|idp|sub-1"))
	clk.at("2026-12-14T11:00:00Z")
	require.NoError(t, r.Record(ctx, "alice", "oidc|idp|sub-1"))
	prev, _ := times(t, c, "alice")
	assert.Equal(t, "2026-12-14T10:00:00Z", prev, "the same identity rolls")

	clk.at("2026-12-15T09:00:00Z")
	require.NoError(t, r.Record(ctx, "alice", "oidc|idp|sub-2"))
	prev, last := times(t, c, "alice")
	assert.Equal(t, "", prev, "a different identity starts afresh")
	assert.Equal(t, "2026-12-15T09:00:00Z", last)

	clk.at("2026-12-15T10:00:00Z")
	require.NoError(t, r.Record(ctx, "alice", "oidc|idp|sub-2"))
	prev, _ = times(t, c, "alice")
	assert.Equal(t, "2026-12-15T09:00:00Z", prev)

	// No claim, or no digest recorded yet: nothing to compare, it rolls.
	cm, _ := c.CoreV1().ConfigMaps(ns).Get(ctx, Name("alice"), metav1.GetOptions{})
	assert.NotEmpty(t, cm.Annotations[ClaimDigestAnnotation])
	assert.NotContains(t, cm.Annotations[ClaimDigestAnnotation], "sub-2", "a digest, not the claim")
}

// A Role that already existed (made by an earlier sign-in) is not deleted when the
// RoleBinding can't be written: only what this call created is taken back.
func TestOnlyAFreshRoleIsTakenBack(t *testing.T) {
	c := newFake()
	clk := &clock{}
	require.NoError(t, newRecorder(c, clk).Record(context.Background(), "alice", ""))
	require.NoError(t, c.RbacV1().RoleBindings(ns).Delete(context.Background(), Name("alice"), metav1.DeleteOptions{}))
	c.PrependReactor("create", "rolebindings", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "rolebindings"}, "x", errors.New("no"))
	})
	require.Error(t, newRecorder(c, clk).Record(context.Background(), "alice", ""))
	_, err := c.RbacV1().Roles(ns).Get(context.Background(), Name("alice"), metav1.GetOptions{})
	assert.NoError(t, err, "the earlier Role stays")
}
