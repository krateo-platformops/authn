//go:build integration
// +build integration

package crdvalidation

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/connectionstatus"
	"github.com/krateo-platformops/authn/internal/helpers/kube/resolvers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/e2e-framework/pkg/envconf"
	"sigs.k8s.io/e2e-framework/pkg/features"
	"sigs.k8s.io/yaml"
)

// authn's own ServiceAccount, with the rights the chart gives it and no others,
// writes the condition ConnectionEncrypted on the three kinds of configuration
// and nothing else of them. While a CRD has no status subresource only the
// condition is missing; once the CRD is upgraded, the next pass writes it.
func TestConnectionEncryptedCondition(t *testing.T) {
	const authnNS = "authn-connections"
	crds := schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}
	f := features.New("configuration status").
		Assess("ConnectionEncrypted", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			t.Setenv("POD_NAMESPACE", authnNS)
			admin := cfg.Client().RESTConfig()
			kube, err := kubernetes.NewForConfig(admin)
			require.NoError(t, err)
			_, err = kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: authnNS}}, metav1.CreateOptions{})
			require.NoError(t, err)
			applyYAML(ctx, t, admin, authnNS, renderChart(t, authnNS, "--show-only", "templates/role.yaml", "--show-only", "templates/rolebinding.yaml"))
			adminDyn, err := dynamic.NewForConfig(admin)
			require.NoError(t, err)

			// The OAuthConfig CRD as it was before the status.
			raw, err := os.ReadFile("../../crds/oauth.authn.krateo.io_oauthconfigs.yaml")
			require.NoError(t, err)
			var crd map[string]any
			require.NoError(t, yaml.Unmarshal(raw, &crd))
			current := &unstructured.Unstructured{Object: crd}
			older := current.DeepCopy()
			version := older.Object["spec"].(map[string]any)["versions"].([]any)[0].(map[string]any)
			delete(version, "subresources")
			delete(version, "additionalPrinterColumns")
			unstructured.RemoveNestedField(version, "schema", "openAPIV3Schema", "properties", "status")
			installed, err := adminDyn.Resource(crds).Create(ctx, older, metav1.CreateOptions{})
			require.NoError(t, err)
			_, err = waitServed(connectionstatus.OAuthConfigs)(ctx, cfg)
			require.NoError(t, err)

			create := func(gvr schema.GroupVersionResource, kind, name string, spec map[string]any) {
				_, err := adminDyn.Resource(gvr).Namespace(authnNS).Create(ctx, &unstructured.Unstructured{Object: map[string]any{
					"apiVersion": gvr.GroupVersion().String(), "kind": kind,
					"metadata": map[string]any{"name": name, "namespace": authnNS}, "spec": spec,
				}}, metav1.CreateOptions{})
				require.NoError(t, err)
			}
			create(connectionstatus.OIDCConfigs, "OIDCConfig", "oidc", map[string]any{"clientID": "c", "redirectURI": "https://portal.example", "discoveryURL": "https://idp.example"})
			create(connectionstatus.LDAPConfigs, "LDAPConfig", "ldap", map[string]any{"dialURL": "ldap://ldap.example", "baseDN": "dc=example"})
			for _, name := range []string{"oauth-1", "oauth-2"} {
				create(connectionstatus.OAuthConfigs, "OAuthConfig", name, map[string]any{"clientID": "c", "authURL": "https://idp.example/a", "tokenURL": "http://idp.example/t",
					"redirectURL": "https://portal.example", "scopes": []any{"user"}, "clientSecretRef": map[string]any{"name": "s", "namespace": authnNS, "key": "k"}})
			}

			rc := rest.CopyConfig(admin)
			rc.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:" + authnNS + ":authn"}
			dyn, err := dynamic.NewForConfig(rc)
			require.NoError(t, err)
			o := connectionstatus.Options{Client: dyn, Namespace: authnNS}
			pass := func() connectionstatus.Result {
				res, err := connectionstatus.Pass(ctx, o)
				require.NoError(t, err)
				return res
			}
			condition := func(gvr schema.GroupVersionResource, name string) map[string]any {
				u, err := adminDyn.Resource(gvr).Namespace(authnNS).Get(ctx, name, metav1.GetOptions{})
				require.NoError(t, err)
				out, _, err := unstructured.NestedSlice(u.Object, "status", "conditions")
				require.NoError(t, err)
				if len(out) == 0 {
					return nil
				}
				require.Len(t, out, 1)
				c := out[0].(map[string]any)
				assert.Equal(t, u.GetGeneration(), c["observedGeneration"])
				return c
			}
			assert.Equal(t, connectionstatus.Result{Configs: 4, NotEncrypted: 3, Written: 2, NoStatus: 1}, pass())
			assert.Equal(t, "True", condition(connectionstatus.OIDCConfigs, "oidc")["status"])
			assert.Equal(t, "False", condition(connectionstatus.LDAPConfigs, "ldap")["status"])
			assert.Nil(t, condition(connectionstatus.OAuthConfigs, "oauth-1"))
			assert.Equal(t, connectionstatus.Result{Configs: 4, NotEncrypted: 3, NoStatus: 1}, pass(), "what is written already isn't written again")

			// The CRD is upgraded.
			installed, err = adminDyn.Resource(crds).Get(ctx, installed.GetName(), metav1.GetOptions{})
			require.NoError(t, err)
			installed.Object["spec"] = current.Object["spec"]
			_, err = adminDyn.Resource(crds).Update(ctx, installed, metav1.UpdateOptions{})
			require.NoError(t, err)
			require.Eventually(t, func() bool { return pass().NoStatus == 0 && condition(connectionstatus.OAuthConfigs, "oauth-2") != nil },
				time.Minute, time.Second, "the condition is written once the CRD has the status")
			assert.Equal(t, "NotEncrypted", condition(connectionstatus.OAuthConfigs, "oauth-1")["reason"])
			assert.Equal(t, connectionstatus.Result{Configs: 4, NotEncrypted: 3}, pass())

			// The spec stays the administrator's, and a change of it is followed.
			ldaps := adminDyn.Resource(connectionstatus.LDAPConfigs).Namespace(authnNS)
			u, err := ldaps.Get(ctx, "ldap", metav1.GetOptions{})
			require.NoError(t, err)
			require.NoError(t, unstructured.SetNestedField(u.Object, true, "spec", "tls"))
			_, err = dyn.Resource(connectionstatus.LDAPConfigs).Namespace(authnNS).Update(ctx, u, metav1.UpdateOptions{})
			assert.True(t, apierrors.IsForbidden(err), "%v", err)
			_, err = ldaps.Update(ctx, u, metav1.UpdateOptions{})
			require.NoError(t, err)
			assert.Equal(t, connectionstatus.Result{Configs: 4, NotEncrypted: 2, Written: 1}, pass())
			assert.Equal(t, "True", condition(connectionstatus.LDAPConfigs, "ldap")["status"])

			// A sign-in reads the configurations as before.
			ldap, err := resolvers.LDAPConfigGet(rc, "ldap")
			require.NoError(t, err)
			assert.Equal(t, "ldap://ldap.example", ldap.Spec.DialURL)
			oauth, err := resolvers.GetOAuthConfig(rc, "oauth-1")
			require.NoError(t, err)
			assert.Equal(t, "http://idp.example/t", oauth.Spec.TokenURL)
			return ctx
		}).Feature()
	testenv.Test(t, f)
}
