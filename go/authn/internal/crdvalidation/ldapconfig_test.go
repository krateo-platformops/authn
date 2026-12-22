//go:build integration
// +build integration

package crdvalidation

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/e2e-framework/pkg/envconf"
	"sigs.k8s.io/e2e-framework/pkg/features"
)

var ldapConfigs = schema.GroupVersionResource{Group: "ldap.authn.krateo.io", Version: "v1alpha1", Resource: "ldapconfigs"}

func ldapConfig(name string, prefix any) *unstructured.Unstructured {
	spec := map[string]any{"dialURL": "ldap://ldap.example:389", "baseDN": "dc=example"}
	if prefix != nil {
		spec["groupPrefix"] = prefix
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "ldap.authn.krateo.io/v1alpha1",
		"kind":       "LDAPConfig",
		"metadata":   map[string]any{"name": name, "namespace": namespace},
		"spec":       spec,
	}}
}

// spec.groupPrefix starts and ends with "/" and holds one or more path segments
// (authn#258): the apiserver accepts exactly those, and an omitted prefix.
func TestLDAPConfigGroupPrefixValidation(t *testing.T) {
	f := features.New("LDAPConfig spec.groupPrefix").
		Assess("valid and invalid", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			dyn, err := dynamic.NewForConfig(cfg.Client().RESTConfig())
			require.NoError(t, err)
			client := dyn.Resource(ldapConfigs).Namespace(namespace)
			i := 0
			create := func(prefix any) error {
				i++
				_, err := client.Create(ctx, ldapConfig(fmt.Sprintf("gp-%d", i), prefix), metav1.CreateOptions{})
				return err
			}
			_, err = client.Create(ctx, ldapConfig("gp-omitted", nil), metav1.CreateOptions{})
			require.NoError(t, err, "omitted: groups keep their name")
			for _, ok := range []string{"/ldap/", "/corp/ldap/", "/a/", "/ldap.v2/", "/org_1:eu-west/", "/" + strings.Repeat("a", 61) + "/"} {
				require.NoError(t, create(ok), "%q must be accepted", ok)
			}
			for _, bad := range []string{
				"", "/", "//", "ldap/", "/ldap", "ldap", "/ldap//", "//ldap/", "/ld ap/", "/ldap/\n", "/ld*p/", "/ldap/ /", "/lda\tp/",
				"/" + strings.Repeat("a", 62) + "/", "/" + strings.Repeat("a/", 40),
			} {
				require.Error(t, create(bad), "%q must be refused", bad)
			}
			require.Error(t, create(5), "not a string")
			return ctx
		}).Feature()
	testenv.Test(t, f)
}
