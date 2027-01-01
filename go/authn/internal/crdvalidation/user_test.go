//go:build integration
// +build integration

package crdvalidation

import (
	"context"
	"testing"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/userstatus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/e2e-framework/pkg/envconf"
	"sigs.k8s.io/e2e-framework/pkg/features"
)

// authn's own ServiceAccount, with the rights the chart gives it and no others,
// writes the condition NameAvailable on a basic User and nothing else of it
// (authn#275). An administrator's update can't write the condition by accident.
func TestUserNameCondition(t *testing.T) {
	const authnNS = "authn-users"
	f := features.New("User status").
		Assess("NameAvailable", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			t.Setenv("POD_NAMESPACE", authnNS)
			admin := cfg.Client().RESTConfig()
			kube, err := kubernetes.NewForConfig(admin)
			require.NoError(t, err)
			_, err = kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: authnNS}}, metav1.CreateOptions{})
			require.NoError(t, err)
			applyYAML(ctx, t, admin, authnNS, renderChart(t, authnNS, "--show-only", "templates/role.yaml", "--show-only", "templates/rolebinding.yaml"))
			_, err = kube.CoreV1().Secrets(authnNS).Create(ctx, &corev1.Secret{ObjectMeta: metav1.ObjectMeta{
				Name: storage.ClientConfigSecretName("alice"),
				Annotations: map[string]string{storage.UsernameAnnotation: "alice", storage.StrategyAnnotation: "oidc",
					storage.ClaimAnnotation: storage.EncodeClaim(storage.StrategyOIDC, "https://idp.example", "s1")},
			}}, metav1.CreateOptions{})
			require.NoError(t, err)

			adminDyn, err := dynamic.NewForConfig(admin)
			require.NoError(t, err)
			users := adminDyn.Resource(userstatus.GVR).Namespace(authnNS)
			for _, name := range []string{"alice", "bob"} {
				made, err := users.Create(ctx, &unstructured.Unstructured{Object: map[string]any{
					"apiVersion": "basic.authn.krateo.io/v1alpha1", "kind": "User",
					"metadata": map[string]any{"name": name, "namespace": authnNS},
					"spec": map[string]any{"displayName": name, "avatarURL": "",
						"passwordRef": map[string]any{"name": name + "-password", "namespace": authnNS, "key": "password"}},
					"status": map[string]any{"conditions": []any{}},
				}}, metav1.CreateOptions{})
				require.NoError(t, err)
				assert.NotContains(t, made.Object, "status", "the status is a subresource")
			}

			rc := rest.CopyConfig(admin)
			rc.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:" + authnNS + ":authn"}
			dyn, err := dynamic.NewForConfig(rc)
			require.NoError(t, err)
			lookup, err := kubeconfig.NewNameLookup(rc, nil)
			require.NoError(t, err)
			o := userstatus.Options{Client: dyn, Namespace: authnNS, Lookup: lookup}
			res, err := userstatus.Pass(ctx, o)
			require.NoError(t, err)
			assert.Equal(t, userstatus.Result{Users: 2, Taken: 1, Written: 2}, res)

			conditions := func(name string) []any {
				u, err := users.Get(ctx, name, metav1.GetOptions{})
				require.NoError(t, err)
				out, _, err := unstructured.NestedSlice(u.Object, "status", "conditions")
				require.NoError(t, err)
				require.Len(t, out, 1)
				return out
			}
			taken := conditions("alice")[0].(map[string]any)
			assert.Equal(t, "False", taken["status"])
			assert.Equal(t, "HeldByAnotherIdentity", taken["reason"])
			assert.Equal(t, "True", conditions("bob")[0].(map[string]any)["status"])

			res, err = userstatus.Pass(ctx, o)
			require.NoError(t, err)
			assert.Zero(t, res.Written, "an unchanged User is not written again")

			// The spec stays the administrator's.
			u, err := dyn.Resource(userstatus.GVR).Namespace(authnNS).Get(ctx, "bob", metav1.GetOptions{})
			require.NoError(t, err)
			require.NoError(t, unstructured.SetNestedField(u.Object, "changed", "spec", "displayName"))
			_, err = dyn.Resource(userstatus.GVR).Namespace(authnNS).Update(ctx, u, metav1.UpdateOptions{})
			assert.True(t, apierrors.IsForbidden(err), "%v", err)

			// An administrator's update of the spec leaves the condition.
			u, err = users.Get(ctx, "bob", metav1.GetOptions{})
			require.NoError(t, err)
			unstructured.RemoveNestedField(u.Object, "status")
			require.NoError(t, unstructured.SetNestedField(u.Object, true, "spec", "disabled"))
			_, err = users.Update(ctx, u, metav1.UpdateOptions{})
			require.NoError(t, err)
			assert.Len(t, conditions("bob"), 1)
			return ctx
		}).Feature()
	testenv.Test(t, f)
}
