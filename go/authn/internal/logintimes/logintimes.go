// Package logintimes records, at each successful person sign-in, when that
// person signed in last and the time before it, on an object the person can
// read but not write.
//
// The object is the ConfigMap login-times-<h> in a dedicated namespace, <h>
// being the first 16 hex characters of the SHA-256 of the username (lowercase),
// the key a RESTAction can compute with a `sha256` builtin. It holds two
// RFC 3339 UTC times:
//
//	previousLogin  the lastLogin before this sign-in; "" at a first sign-in
//	lastLogin      this sign-in
//
// authn writes it as itself. The same sign-in makes sure the person holds a
// Role that lets them `get` exactly that ConfigMap and nothing else (no list,
// no watch, no update, no patch, no delete), and a RoleBinding to them. The
// person therefore reads their own times and can't change them.
//
// Nothing here may fail a sign-in: Record returns its error for the caller to
// log, and its errors name no object and no person (kerr.Wrap).
package logintimes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

const (
	// KeyPrevious and KeyLast are the ConfigMap's data keys.
	KeyPrevious = "previousLogin"
	KeyLast     = "lastLogin"

	// Prefix names the person's ConfigMap, Role and RoleBinding.
	Prefix = "login-times-"

	// MaxConflicts bounds the retries of an update that lost a race with
	// another sign-in of the same person. It counts attempts; it is not a time.
	MaxConflicts = 5

	managedBy = "authn"
)

// Name is the name of the person's ConfigMap, Role and RoleBinding.
func Name(username string) string {
	sum := sha256.Sum256([]byte(username))
	return Prefix + hex.EncodeToString(sum[:])[:16]
}

// Recorder writes the times. A nil *Recorder records nothing.
type Recorder struct {
	Client    kubernetes.Interface
	Namespace string
	// Now is the clock; nil is time.Now.
	Now func() time.Time
}

func (r *Recorder) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

// Record stamps username's sign-in and makes sure they can read it.
func (r *Recorder) Record(ctx context.Context, username string) error {
	if r == nil || r.Namespace == "" || username == "" {
		return nil
	}
	name := Name(username)
	return errors.Join(
		r.stamp(ctx, name),
		r.grant(ctx, name, username),
	)
}

func labels() map[string]string {
	return map[string]string{"app.kubernetes.io/managed-by": managedBy}
}

// stamp rolls lastLogin into previousLogin and sets lastLogin to now.
func (r *Recorder) stamp(ctx context.Context, name string) error {
	cms := r.Client.CoreV1().ConfigMaps(r.Namespace)
	now := r.now().Format(time.RFC3339)
	var err error
	for attempt := 0; attempt < MaxConflicts; attempt++ {
		var cm *corev1.ConfigMap
		cm, err = cms.Get(ctx, name, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(err):
			_, err = cms.Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: r.Namespace, Labels: labels()},
				Data:       map[string]string{KeyPrevious: "", KeyLast: now},
			}, metav1.CreateOptions{})
			if apierrors.IsAlreadyExists(err) {
				continue // another sign-in created it first: roll it instead
			}
			return kerr.Wrap("recording the sign-in", err)
		case err != nil:
			return kerr.Wrap("reading the sign-in times", err)
		}
		next := cm.DeepCopy()
		if next.Data == nil {
			next.Data = map[string]string{}
		}
		next.Data[KeyPrevious] = cm.Data[KeyLast]
		next.Data[KeyLast] = now
		_, err = cms.Update(ctx, next, metav1.UpdateOptions{})
		if apierrors.IsConflict(err) {
			continue
		}
		return kerr.Wrap("recording the sign-in", err)
	}
	return kerr.Wrap("recording the sign-in", err)
}

// RoleRules is what the person's Role grants: get on their one ConfigMap.
func RoleRules(name string) []rbacv1.PolicyRule {
	return []rbacv1.PolicyRule{{
		APIGroups:     []string{""},
		Resources:     []string{"configmaps"},
		ResourceNames: []string{name},
		Verbs:         []string{"get"},
	}}
}

// grant makes the person's Role and RoleBinding exist as they should, creating
// or updating them, never duplicating them.
func (r *Recorder) grant(ctx context.Context, name, username string) error {
	return errors.Join(r.ensureRole(ctx, name), r.ensureBinding(ctx, name, username))
}

func (r *Recorder) ensureRole(ctx context.Context, name string) error {
	roles := r.Client.RbacV1().Roles(r.Namespace)
	want := RoleRules(name)
	got, err := roles.Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		_, err = roles.Create(ctx, &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: r.Namespace, Labels: labels()},
			Rules:      want,
		}, metav1.CreateOptions{})
		if apierrors.IsAlreadyExists(err) {
			return nil
		}
		return kerr.Wrap("granting the sign-in times", err)
	case err != nil:
		return kerr.Wrap("reading the sign-in times Role", err)
	}
	if slices.EqualFunc(got.Rules, want, func(a, b rbacv1.PolicyRule) bool { return equalRule(a, b) }) {
		return nil
	}
	next := got.DeepCopy()
	next.Rules = want
	_, err = roles.Update(ctx, next, metav1.UpdateOptions{})
	return kerr.Wrap("granting the sign-in times", err)
}

func (r *Recorder) ensureBinding(ctx context.Context, name, username string) error {
	bindings := r.Client.RbacV1().RoleBindings(r.Namespace)
	subject := rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: username}
	ref := rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name}
	got, err := bindings.Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		_, err = bindings.Create(ctx, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: r.Namespace, Labels: labels()},
			Subjects:   []rbacv1.Subject{subject},
			RoleRef:    ref,
		}, metav1.CreateOptions{})
		if apierrors.IsAlreadyExists(err) {
			return nil
		}
		return kerr.Wrap("granting the sign-in times", err)
	case err != nil:
		return kerr.Wrap("reading the sign-in times RoleBinding", err)
	}
	if len(got.Subjects) == 1 && got.Subjects[0] == subject {
		return nil
	}
	next := got.DeepCopy()
	next.Subjects = []rbacv1.Subject{subject}
	_, err = bindings.Update(ctx, next, metav1.UpdateOptions{})
	return kerr.Wrap("granting the sign-in times", err)
}

func equalRule(a, b rbacv1.PolicyRule) bool {
	return slices.Equal(a.APIGroups, b.APIGroups) && slices.Equal(a.Resources, b.Resources) &&
		slices.Equal(a.ResourceNames, b.ResourceNames) && slices.Equal(a.Verbs, b.Verbs) &&
		len(a.NonResourceURLs) == 0 && len(b.NonResourceURLs) == 0
}
