package config

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestBindingsOf(t *testing.T) {
	user := func(name string) []rbacv1.Subject { return []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: name}} }
	rb := func(ns, name string, s []rbacv1.Subject) *rbacv1.RoleBinding {
		return &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Subjects: s, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "r"}}
	}
	cli := fake.NewClientset(
		rb("b", "x", user("alice")), rb("a", "y", append(user("bob"), user("alice")...)),
		rb("a", "bob", user("bob")), rb("a", "alices", user("Alice")),
		rb("a", "group", []rbacv1.Subject{{Kind: rbacv1.GroupKind, Name: "alice"}}),
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "z"}, Subjects: user("alice"), RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "view"}},
	)
	want := []Binding{
		{Kind: "ClusterRoleBinding", Name: "z", Role: "ClusterRole/view"},
		{Kind: "RoleBinding", Namespace: "a", Name: "y", Role: "Role/r"},
		{Kind: "RoleBinding", Namespace: "b", Name: "x", Role: "Role/r"},
	}
	n, got, err := BindingsOf(t.Context(), cli, "alice", 10)
	require.NoError(t, err)
	assert.Equal(t, 3, n)
	assert.Equal(t, want, got)

	n, got, err = BindingsOf(t.Context(), cli, "alice", 2)
	require.NoError(t, err)
	assert.Equal(t, 3, n, "all are counted")
	assert.Equal(t, want[:2], got)

	n, got, err = BindingsOf(t.Context(), cli, "nobody", 2)
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.NotNil(t, got, "an empty list, never null")
}

// Every page is read, and one that fails is an error, never a shorter list.
func TestBindingsOfReadsEveryPage(t *testing.T) {
	for _, resource := range []string{"rolebindings", "clusterrolebindings"} {
		for _, broken := range []bool{false, true} {
			t.Run(fmt.Sprint(resource, broken), func(t *testing.T) {
				cli := fake.NewClientset()
				cli.PrependReactor("list", resource, func(a k8stesting.Action) (bool, runtime.Object, error) {
					name, next := "one", "next"
					if a.(k8stesting.ListActionImpl).GetListOptions().Continue != "" {
						if broken {
							return true, nil, assert.AnError
						}
						name, next = "two", ""
					}
					m, s := metav1.ObjectMeta{Name: name}, []rbacv1.Subject{{Kind: rbacv1.UserKind, Name: "alice"}}
					if resource == "rolebindings" {
						return true, &rbacv1.RoleBindingList{ListMeta: metav1.ListMeta{Continue: next}, Items: []rbacv1.RoleBinding{{ObjectMeta: m, Subjects: s}}}, nil
					}
					return true, &rbacv1.ClusterRoleBindingList{ListMeta: metav1.ListMeta{Continue: next}, Items: []rbacv1.ClusterRoleBinding{{ObjectMeta: m, Subjects: s}}}, nil
				})
				n, _, err := BindingsOf(t.Context(), cli, "alice", 10)
				if broken {
					require.Error(t, err)
					assert.Zero(t, n)
					return
				}
				require.NoError(t, err)
				assert.Equal(t, 2, n)
			})
		}
	}
}
