package config

import (
	"cmp"
	"context"
	"slices"

	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// Binding is a RoleBinding or ClusterRoleBinding that names a user.
type Binding struct {
	Kind string `json:"kind"`
	// Namespace is empty for a ClusterRoleBinding.
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
	// Role is the role it gives, as Role/<name> or ClusterRole/<name>.
	Role string `json:"role"`
}

const bindingsPage = 500

// BindingsOf returns how many RoleBindings and ClusterRoleBindings name username
// as a User subject (namesUser, the name guard's rule), and the first most of
// them, sorted: the cluster-wide ones first. Rights through a group aren't in it.
func BindingsOf(ctx context.Context, cli kubernetes.Interface, username string, most int) (int, []Binding, error) {
	found := []Binding{}
	add := func(kind string, m metav1.ObjectMeta, subjects []rbacv1.Subject, role rbacv1.RoleRef) {
		if namesUser(subjects, username) {
			found = append(found, Binding{Kind: kind, Namespace: m.Namespace, Name: m.Name, Role: role.Kind + "/" + role.Name})
		}
	}
	for opts := (metav1.ListOptions{Limit: bindingsPage}); ; {
		l, err := cli.RbacV1().ClusterRoleBindings().List(ctx, opts)
		if err != nil {
			return 0, nil, kerr.Wrap("listing ClusterRoleBindings", err)
		}
		for i := range l.Items {
			add("ClusterRoleBinding", l.Items[i].ObjectMeta, l.Items[i].Subjects, l.Items[i].RoleRef)
		}
		if opts.Continue = l.Continue; opts.Continue == "" {
			break
		}
	}
	for opts := (metav1.ListOptions{Limit: bindingsPage}); ; {
		l, err := cli.RbacV1().RoleBindings(metav1.NamespaceAll).List(ctx, opts)
		if err != nil {
			return 0, nil, kerr.Wrap("listing RoleBindings", err)
		}
		for i := range l.Items {
			add("RoleBinding", l.Items[i].ObjectMeta, l.Items[i].Subjects, l.Items[i].RoleRef)
		}
		if opts.Continue = l.Continue; opts.Continue == "" {
			break
		}
	}
	slices.SortFunc(found, func(a, b Binding) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Namespace, b.Namespace), cmp.Compare(a.Name, b.Name))
	})
	return len(found), found[:min(most, len(found))], nil
}
