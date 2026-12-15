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
// Leaving: the RoleBinding is a grant, and the ConfigMap is personal data. All
// three carry the label identity.krateo.io/user=<usernames.Bounded(username, 56)>
// (when that is a valid label value) and always the annotation
// identity.krateo.io/username=<username>, so identity lifecycle finds the person's grant, and the
// ConfigMap and the Role are OWNED by the RoleBinding (blockOwnerDeletion), so
// deleting the RoleBinding with foreground propagation removes both first. (The
// Role is created before the RoleBinding, which names it, and gets its owner once
// the RoleBinding exists.) authn
// needs no deprovision logic of its own.
//
// Re-creation: the ConfigMap records a digest of the verified identity's claim
// (issuer and subject). A different identity signing in under the same username
// does not inherit the previous holder's lastLogin: its previousLogin is empty.
//
// Nothing here may fail a sign-in: Record returns its error for the caller to
// log, and its errors name no object and no person (kerr.Wrap).
package logintimes

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/kerr"
	"github.com/krateo-platformops/plumbing/usernames"
	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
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

	// UserLabel is the label identity lifecycle finds a person's grants by. Its
	// value is userLabel(username): usernames.Bounded(username, UserLabelMaxLen),
	// stamped only when that is a valid label value.
	UserLabel = "identity.krateo.io/user"

	// UsernameAnnotation holds the exact username, always, on all three objects,
	// whether or not the label could be stamped.
	UsernameAnnotation = "identity.krateo.io/username"

	// UserLabelMaxLen is the bound of UserLabel, the one authn's own
	// username-label uses (frozen with plumbing's usernames.Bounded).
	UserLabelMaxLen = 56

	// ClaimDigestAnnotation holds the SHA-256 (hex) of the verified identity's
	// claim, on the ConfigMap.
	ClaimDigestAnnotation = "authn.krateo.io/claim-sha256"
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
	// Log receives the one notice Record makes itself (a username that is not a
	// valid label value); it names no one. The zero Logger discards it.
	Log zerolog.Logger
}

func (r *Recorder) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

// Record stamps username's sign-in and makes sure they can read it. claim is the
// verified identity's claim ("" when it has none).
func (r *Recorder) Record(ctx context.Context, username, claim string) error {
	if r == nil || r.Namespace == "" || username == "" {
		return nil
	}
	name := Name(username)
	lbls := r.labels(username)
	anns := map[string]string{UsernameAnnotation: username}
	// The API server resolves a RoleBinding's roleRef when it is created, so the Role
	// comes first, without an owner (it holds names, nothing personal). Then the
	// RoleBinding, which owns the Role and the ConfigMap: the Role gets its owner,
	// and the ConfigMap, the personal data, is written only once the RoleBinding
	// exists, so nothing personal can outlive the person's grant.
	created, err := r.ensureRole(ctx, name, lbls, anns, nil)
	if err != nil {
		return err
	}
	owner, err := r.ensureBinding(ctx, name, username, lbls, anns)
	if err != nil {
		if created {
			// This call made the Role and its RoleBinding can't be written: leave no stray
			// object. Best effort; the next sign-in makes both.
			if derr := r.Client.RbacV1().Roles(r.Namespace).Delete(ctx, name, metav1.DeleteOptions{}); derr != nil && !apierrors.IsNotFound(derr) {
				r.Log.Warn().Err(kerr.Wrap("removing the unused sign-in times Role", derr)).Msg("sign-in times Role left behind")
			}
		}
		return err
	}
	return errors.Join(
		func() error { _, err := r.ensureRole(ctx, name, lbls, anns, owner); return err }(),
		r.stamp(ctx, name, lbls, anns, owner, claim),
	)
}

// userLabel is the value of UserLabel for username, and false when it is not a
// valid label value (a username starting with an uppercase letter or a symbol, as an
// LDAP uid may): the label is then left off and the annotation says whose it is.
// The one place the scheme lives.
func userLabel(username string) (string, bool) {
	v := usernames.Bounded(username, UserLabelMaxLen)
	if len(validation.IsValidLabelValue(v)) > 0 {
		return "", false
	}
	return v, true
}

// labels is what every object of the person carries.
func (r *Recorder) labels(username string) map[string]string {
	l := map[string]string{"app.kubernetes.io/managed-by": managedBy}
	if v, ok := userLabel(username); ok {
		l[UserLabel] = v
	} else {
		r.Log.Warn().Msg("sign-in times kept without the user label: the username has no valid label value")
	}
	return l
}

func ownerOf(b *rbacv1.RoleBinding) []metav1.OwnerReference {
	yes := true
	return []metav1.OwnerReference{{
		APIVersion:         rbacv1.SchemeGroupVersion.String(),
		Kind:               "RoleBinding",
		Name:               b.Name,
		UID:                b.UID,
		BlockOwnerDeletion: &yes,
	}}
}

func sameOwners(a, b []metav1.OwnerReference) bool {
	return slices.EqualFunc(a, b, func(x, y metav1.OwnerReference) bool {
		return x.APIVersion == y.APIVersion && x.Kind == y.Kind && x.Name == y.Name && x.UID == y.UID &&
			x.BlockOwnerDeletion != nil && y.BlockOwnerDeletion != nil && *x.BlockOwnerDeletion == *y.BlockOwnerDeletion
	})
}

func hasLabels(have, want map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}

func merged(have, want map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range have {
		out[k] = v
	}
	for k, v := range want {
		out[k] = v
	}
	return out
}

func digest(claim string) string {
	sum := sha256.Sum256([]byte(claim))
	return hex.EncodeToString(sum[:])
}

// stamp rolls lastLogin into previousLogin and sets lastLogin to now. A ConfigMap
// recorded for another identity (its claim digest differs) starts afresh.
func (r *Recorder) stamp(ctx context.Context, name string, lbls, anns map[string]string, owner []metav1.OwnerReference, claim string) error {
	cms := r.Client.CoreV1().ConfigMaps(r.Namespace)
	now := r.now().Format(time.RFC3339)
	var err error
	for attempt := 0; attempt < MaxConflicts; attempt++ {
		var cm *corev1.ConfigMap
		cm, err = cms.Get(ctx, name, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(err):
			fresh := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: r.Namespace, Labels: lbls, Annotations: merged(nil, anns), OwnerReferences: owner},
				Data:       map[string]string{KeyPrevious: "", KeyLast: now},
			}
			if claim != "" {
				fresh.Annotations[ClaimDigestAnnotation] = digest(claim)
			}
			_, err = cms.Create(ctx, fresh, metav1.CreateOptions{})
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
		previous := cm.Data[KeyLast]
		if have := cm.Annotations[ClaimDigestAnnotation]; claim != "" && have != "" && have != digest(claim) {
			previous = "" // another identity held this username
		}
		next.Data[KeyPrevious] = previous
		next.Data[KeyLast] = now
		next.Labels = merged(cm.Labels, lbls)
		next.Annotations = merged(cm.Annotations, anns)
		next.OwnerReferences = owner
		if claim != "" {
			next.Annotations[ClaimDigestAnnotation] = digest(claim)
		}
		_, err = cms.Update(ctx, next, metav1.UpdateOptions{})
		if apierrors.IsConflict(err) {
			continue
		}
		return kerr.Wrap("recording the sign-in", err)
	}
	return kerr.Wrap("recording the sign-in", err)
}

// AuthnRules is what authn's own Role in the sign-in times namespace grants, and
// the chart renders exactly this (TestChartLoginTimesGrantsAuthnExactlyThat):
// ConfigMaps, Roles and RoleBindings, get, create and update, delete on Roles (to undo a
// half-made grant), and update on the
// RoleBinding finalizers subresource, which the API server asks of whoever sets an
// ownerReference with blockOwnerDeletion to a RoleBinding when
// OwnerReferencesPermissionEnforcement is on. Namespaced; nothing else.
func AuthnRules() []rbacv1.PolicyRule {
	return []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get", "create", "update"}},
		{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"roles", "rolebindings"}, Verbs: []string{"get", "create", "update"}},
		// Only to take back a Role this very sign-in created when its RoleBinding can't be written.
		{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"roles"}, Verbs: []string{"delete"}},
		{APIGroups: []string{rbacv1.GroupName}, Resources: []string{"rolebindings/finalizers"}, Verbs: []string{"update"}},
	}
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

// ensureRole makes the person's Role exist as it should, creating or updating it,
// never duplicating it. owner, when set, becomes its owner (their RoleBinding);
// nil leaves the owners as they are.
func (r *Recorder) ensureRole(ctx context.Context, name string, lbls, anns map[string]string, owner []metav1.OwnerReference) (created bool, _ error) {
	roles := r.Client.RbacV1().Roles(r.Namespace)
	want := RoleRules(name)
	got, err := roles.Get(ctx, name, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		_, err = roles.Create(ctx, &rbacv1.Role{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: r.Namespace, Labels: lbls, Annotations: merged(nil, anns), OwnerReferences: owner},
			Rules:      want,
		}, metav1.CreateOptions{})
		if apierrors.IsAlreadyExists(err) {
			return false, nil
		}
		return err == nil, kerr.Wrap("granting the sign-in times", err)
	case err != nil:
		return false, kerr.Wrap("reading the sign-in times Role", err)
	}
	if slices.EqualFunc(got.Rules, want, equalRule) && hasLabels(got.Labels, lbls) && hasLabels(got.Annotations, anns) && (owner == nil || sameOwners(got.OwnerReferences, owner)) {
		return false, nil
	}
	next := got.DeepCopy()
	next.Rules = want
	next.Labels = merged(got.Labels, lbls)
	next.Annotations = merged(got.Annotations, anns)
	if owner != nil {
		next.OwnerReferences = owner
	}
	_, err = roles.Update(ctx, next, metav1.UpdateOptions{})
	return false, kerr.Wrap("granting the sign-in times", err)
}

// ensureBinding makes the person's RoleBinding exist as it should and returns the
// owner reference its dependents carry.
func (r *Recorder) ensureBinding(ctx context.Context, name, username string, lbls, anns map[string]string) ([]metav1.OwnerReference, error) {
	bindings := r.Client.RbacV1().RoleBindings(r.Namespace)
	subject := rbacv1.Subject{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: username}
	ref := rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: name}
	for attempt := 0; attempt < MaxConflicts; attempt++ {
		got, err := bindings.Get(ctx, name, metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(err):
			created, err := bindings.Create(ctx, &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: r.Namespace, Labels: lbls, Annotations: merged(nil, anns)},
				Subjects:   []rbacv1.Subject{subject},
				RoleRef:    ref,
			}, metav1.CreateOptions{})
			if apierrors.IsAlreadyExists(err) {
				continue
			}
			if err != nil {
				return nil, kerr.Wrap("granting the sign-in times", err)
			}
			return ownerOf(created), nil
		case err != nil:
			return nil, kerr.Wrap("reading the sign-in times RoleBinding", err)
		}
		if len(got.Subjects) == 1 && got.Subjects[0] == subject && hasLabels(got.Labels, lbls) && hasLabels(got.Annotations, anns) {
			return ownerOf(got), nil
		}
		next := got.DeepCopy()
		next.Subjects = []rbacv1.Subject{subject}
		next.Labels = merged(got.Labels, lbls)
		next.Annotations = merged(got.Annotations, anns)
		updated, err := bindings.Update(ctx, next, metav1.UpdateOptions{})
		if apierrors.IsConflict(err) {
			continue
		}
		if err != nil {
			return nil, kerr.Wrap("granting the sign-in times", err)
		}
		return ownerOf(updated), nil
	}
	return nil, kerr.Wrap("granting the sign-in times", fmt.Errorf("the RoleBinding kept changing"))
}

func equalRule(a, b rbacv1.PolicyRule) bool {
	return slices.Equal(a.APIGroups, b.APIGroups) && slices.Equal(a.Resources, b.Resources) &&
		slices.Equal(a.ResourceNames, b.ResourceNames) && slices.Equal(a.Verbs, b.Verbs) &&
		len(a.NonResourceURLs) == 0 && len(b.NonResourceURLs) == 0
}
