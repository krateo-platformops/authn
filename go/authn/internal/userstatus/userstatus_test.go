package userstatus

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	basicv1alpha1 "github.com/krateo-platformops/authn/apis/authn/basic/v1alpha1"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
)

const ns = "krateo-system"

// lookup answers the session Secret of each username.
type lookup struct {
	secrets map[string]*corev1.Secret
	err     error
}

func (*lookup) Owner(context.Context, string) (storage.Owner, error) {
	return storage.Owner{}, nil
}

func (l *lookup) SessionSecret(_ context.Context, username string) (*corev1.Secret, error) {
	return l.secrets[username], l.err
}
func (l *lookup) Secret(_ context.Context, name string) (*corev1.Secret, error) {
	return l.secrets[name], l.err
}
func (l *lookup) Provisioned(context.Context, string) (bool, error) { return true, nil }
func (l *lookup) BoundAsUser(context.Context, string) (bool, error) { return true, nil }

func held(username, claim, strategy string) *corev1.Secret {
	ann := map[string]string{storage.UsernameAnnotation: username, storage.StrategyAnnotation: strategy}
	if claim != "" {
		ann[storage.ClaimAnnotation] = claim
	}
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: username + "-clientconfig", Annotations: ann}}
}

func user(name string) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": basicv1alpha1.Group + "/" + basicv1alpha1.Version, "kind": "User",
		"metadata": map[string]any{"name": name, "namespace": ns, "generation": int64(3)},
		"spec":     map[string]any{"displayName": name, "unknownToThisAuthn": "kept"},
	}}
}

func client(objs ...runtime.Object) *fake.FakeDynamicClient {
	return fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(),
		map[schema.GroupVersionResource]string{GVR: "UserList"}, objs...)
}

func conditionOf(t *testing.T, c *fake.FakeDynamicClient, name string) *metav1.Condition {
	t.Helper()
	obj, err := c.Resource(GVR).Namespace(ns).Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(t, err)
	kept, _, _ := unstructured.NestedString(obj.Object, "spec", "unknownToThisAuthn")
	assert.Equal(t, "kept", kept, "what authn doesn't know is left as it is")
	var u basicv1alpha1.User
	require.NoError(t, runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &u))
	return meta.FindStatusCondition(u.Status.Conditions, basicv1alpha1.ConditionNameAvailable)
}

// okf-feature: one-identity-per-username
func TestPassSaysWhoseTheNameIs(t *testing.T) {
	others := storage.EncodeClaim(storage.StrategyOIDC, "https://idp.example", "canary-subject")
	for _, tc := range []struct {
		name   string
		secret *corev1.Secret
		status metav1.ConditionStatus
		reason string
	}{
		{"nobody has signed in", nil, metav1.ConditionTrue, basicv1alpha1.ReasonNameAvailable},
		{"the User's own", held("alice", storage.EncodeClaim(storage.StrategyBasic, ns, "alice"), "basic"), metav1.ConditionTrue, basicv1alpha1.ReasonNameAvailable},
		{"its own, from before claims", held("alice", "", "basic"), metav1.ConditionTrue, basicv1alpha1.ReasonNameAvailable},
		{"a person who signed in with OIDC", held("alice", others, "oidc"), metav1.ConditionFalse, basicv1alpha1.ReasonNameHeldByAnother},
		{"a name reserved for somebody", held("alice", others, ""), metav1.ConditionFalse, basicv1alpha1.ReasonNameHeldByAnother},
		{"a ServiceAccount mapping of that name", held("alice", storage.EncodeClaim(storage.StrategyServiceAccount, ns, "alice"), "serviceaccount"),
			metav1.ConditionFalse, basicv1alpha1.ReasonNameHeldByAnother},
		{"an OIDC credential from before claims", held("alice", "", "oidc"), metav1.ConditionFalse, basicv1alpha1.ReasonNameHeldByEarlierCredential},
	} {
		for _, exact := range []bool{false, true} {
			t.Run(tc.name, func(t *testing.T) {
				l := &lookup{secrets: map[string]*corev1.Secret{}}
				if tc.secret != nil {
					l.secrets["alice"], l.secrets[tc.secret.Name] = tc.secret, tc.secret
				}
				c := client(user("alice"))
				o := Options{Client: c, Namespace: ns, Lookup: l, Naming: storage.Naming{Exact: exact}}
				res, err := Pass(context.Background(), o)
				require.NoError(t, err)
				assert.Equal(t, 1, res.Written)
				assert.Equal(t, tc.status == metav1.ConditionFalse, res.Taken == 1)
				got := conditionOf(t, c, "alice")
				require.NotNil(t, got)
				assert.Equal(t, tc.status, got.Status)
				assert.Equal(t, tc.reason, got.Reason)
				assert.EqualValues(t, 3, got.ObservedGeneration)
				assert.NotContains(t, got.Message, "canary")
				assert.NotContains(t, got.Message, "oidc")

				res, err = Pass(context.Background(), o)
				require.NoError(t, err)
				assert.Zero(t, res.Written, "nothing changed, nothing is written")
			})
		}
	}
}

// A User whose name nobody holds and the installation refuses says so; one that
// has signed in, or has another name, is as before.
func TestPassSaysTheInstallationRefusesTheName(t *testing.T) {
	names, err := kubeconfig.NewRefusedNames([]string{"team-"}, nil)
	require.NoError(t, err)
	for _, exact := range []bool{false, true} {
		own := held("team-b", storage.EncodeClaim(storage.StrategyBasic, ns, "team-b"), "basic")
		l := &lookup{secrets: map[string]*corev1.Secret{"team-b": own, own.Name: own}}
		c := client(user("team-a"), user("team-b"), user("alice"))
		o := Options{Client: c, Namespace: ns, Lookup: l, Naming: storage.Naming{Exact: exact}, RefusedNames: names}
		res, err := Pass(context.Background(), o)
		require.NoError(t, err)
		assert.Equal(t, Result{Users: 3, Taken: 1, Written: 3}, res)
		got := conditionOf(t, c, "team-a")
		assert.Equal(t, metav1.ConditionFalse, got.Status)
		assert.Equal(t, basicv1alpha1.ReasonNameReserved, got.Reason)
		assert.Equal(t, metav1.ConditionTrue, conditionOf(t, c, "team-b").Status)
		assert.Equal(t, metav1.ConditionTrue, conditionOf(t, c, "alice").Status)

		o.RefusedNames = kubeconfig.RefusedNames{}
		_, err = Pass(context.Background(), o)
		require.NoError(t, err)
		assert.Equal(t, metav1.ConditionTrue, conditionOf(t, c, "team-a").Status, "the list was taken back")
	}
}

// Somebody else takes the name after the User was looked at, and gives it back.
//
// okf-feature: one-identity-per-username
func TestPassFollowsAChange(t *testing.T) {
	l := &lookup{secrets: map[string]*corev1.Secret{}}
	c := client(user("alice"))
	o := Options{Client: c, Namespace: ns, Lookup: l}
	pass := func() metav1.ConditionStatus {
		_, err := Pass(context.Background(), o)
		require.NoError(t, err)
		return conditionOf(t, c, "alice").Status
	}
	assert.Equal(t, metav1.ConditionTrue, pass())
	l.secrets["alice"] = held("alice", storage.EncodeClaim(storage.StrategyOIDC, "https://idp.example", "s"), "oidc")
	assert.Equal(t, metav1.ConditionFalse, pass())
	delete(l.secrets, "alice")
	assert.Equal(t, metav1.ConditionTrue, pass())
}

// What can't be read is not guessed: the condition stays as it was. One User
// that can't be written doesn't stop the others.
func TestPassFailures(t *testing.T) {
	c := client(user("alice"))
	res, err := Pass(context.Background(), Options{Client: c, Namespace: ns, Lookup: &lookup{err: errors.New("down")}})
	require.NoError(t, err)
	assert.Equal(t, Result{Users: 1, Failed: 1}, res)
	assert.Nil(t, conditionOf(t, c, "alice"))

	c = client(user("alice"), user("bob"), user("carol"))
	c.PrependReactor("update", "users", func(a clienttesting.Action) (bool, runtime.Object, error) {
		assert.Equal(t, "status", a.GetSubresource(), "only the status is ever written")
		switch a.(clienttesting.UpdateAction).GetObject().(*unstructured.Unstructured).GetName() {
		case "alice": // an authn-crds older than the status
			return true, nil, apierrors.NewNotFound(GVR.GroupResource(), "alice")
		case "bob":
			return true, nil, apierrors.NewConflict(GVR.GroupResource(), "bob", errors.New("changed"))
		}
		return false, nil, nil
	})
	res, err = Pass(context.Background(), Options{Client: c, Namespace: ns, Lookup: &lookup{}})
	require.NoError(t, err)
	assert.Equal(t, Result{Users: 3, Failed: 1, Written: 1}, res)
	assert.NotNil(t, conditionOf(t, c, "carol"))
}

// The log says an outage once, not once a pass, and names nobody.
func TestRunLogsAnOutageOnce(t *testing.T) {
	c := client(user("alice"))
	calls := 0
	ctx, cancel := context.WithCancel(context.Background())
	c.PrependReactor("list", "users", func(clienttesting.Action) (bool, runtime.Object, error) {
		if calls++; calls == 5 {
			cancel()
		}
		return true, nil, apierrors.NewForbidden(GVR.GroupResource(), "alice", errors.New("canary"))
	})
	var log bytes.Buffer
	Run(ctx, Options{Client: c, Namespace: ns, Lookup: &lookup{}, Interval: time.Millisecond, Log: zerolog.New(&log)})
	assert.Equal(t, 5, calls)
	assert.Equal(t, 1, bytes.Count(log.Bytes(), []byte("not checked")))
	assert.NotContains(t, log.String(), "alice")
	assert.NotContains(t, log.String(), "canary")
}
