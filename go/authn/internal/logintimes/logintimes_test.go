package logintimes

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const ns = "logins"

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }
func (c *clock) at(s string) {
	c.t, _ = time.Parse(time.RFC3339, s)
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
	c := fake.NewSimpleClientset()
	clk := &clock{}
	clk.at("2026-12-14T10:00:00Z")
	require.NoError(t, newRecorder(c, clk).Record(context.Background(), "alice"))
	prev, last := times(t, c, "alice")
	assert.Equal(t, "", prev)
	assert.Equal(t, "2026-12-14T10:00:00Z", last)
}

func TestPreviousLoginRollsForward(t *testing.T) {
	c := fake.NewSimpleClientset()
	clk := &clock{}
	r := newRecorder(c, clk)
	for i, at := range []string{"2026-12-14T10:00:00Z", "2026-12-14T11:30:00Z", "2026-12-15T08:00:00Z"} {
		clk.at(at)
		require.NoError(t, r.Record(context.Background(), "alice"), "sign-in %d", i)
	}
	prev, last := times(t, c, "alice")
	assert.Equal(t, "2026-12-14T11:30:00Z", prev)
	assert.Equal(t, "2026-12-15T08:00:00Z", last)
}

func TestPeopleAreSeparate(t *testing.T) {
	c := fake.NewSimpleClientset()
	clk := &clock{}
	r := newRecorder(c, clk)
	clk.at("2026-12-14T10:00:00Z")
	require.NoError(t, r.Record(context.Background(), "alice"))
	clk.at("2026-12-14T12:00:00Z")
	require.NoError(t, r.Record(context.Background(), "bob"))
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
	c := fake.NewSimpleClientset()
	clk := &clock{}
	r := newRecorder(c, clk)
	clk.at("2026-12-14T10:00:00Z")
	for i := 0; i < 3; i++ {
		require.NoError(t, r.Record(context.Background(), "alice"))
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

	require.NoError(t, r.Record(context.Background(), "alice"))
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
	c := fake.NewSimpleClientset()
	clk := &clock{}
	r := newRecorder(c, clk)
	clk.at("2026-12-14T10:00:00Z")
	require.NoError(t, r.Record(context.Background(), "alice"))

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
	require.NoError(t, r.Record(context.Background(), "alice"))
	prev, last := times(t, c, "alice")
	assert.Equal(t, "2026-12-14T10:00:00Z", prev)
	assert.Equal(t, "2026-12-14T11:00:00Z", last)

	// Always conflicting: gives up after MaxConflicts, with an error.
	attempts := 0
	c.PrependReactor("update", "configmaps", func(k8stesting.Action) (bool, runtime.Object, error) {
		attempts++
		return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "configmaps"}, "x", errors.New("modified"))
	})
	require.Error(t, r.Record(context.Background(), "alice"))
	assert.Equal(t, MaxConflicts, attempts)
}

// Two first sign-ins at once: one creates, the other rolls it.
func TestFirstLoginRaceCreatesOnce(t *testing.T) {
	c := fake.NewSimpleClientset()
	clk := &clock{}
	r := newRecorder(c, clk)
	clk.at("2026-12-14T10:00:00Z")
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- r.Record(context.Background(), "alice") }()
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
	c := fake.NewSimpleClientset()
	boom := func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "configmaps"}, Name(logtest.User),
			fmt.Errorf(`User "authn" cannot do it for %s`, logtest.User))
	}
	c.PrependReactor("*", "*", boom)
	clk := &clock{}
	err := newRecorder(c, clk).Record(context.Background(), logtest.User)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), logtest.Marker)
	assert.NotContains(t, err.Error(), Name(logtest.User))
}

func TestNilAndEmptyRecordNothing(t *testing.T) {
	var r *Recorder
	assert.NoError(t, r.Record(context.Background(), "alice"))
	c := fake.NewSimpleClientset()
	assert.NoError(t, (&Recorder{Client: c}).Record(context.Background(), "alice"), "no namespace: off")
	assert.NoError(t, newRecorder(c, &clock{}).Record(context.Background(), ""))
	assert.Empty(t, c.Actions())
}
