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

var oidcConfigs = schema.GroupVersionResource{Group: "oidc.authn.krateo.io", Version: "v1alpha1", Resource: "oidcconfigs"}

func oidcConfig(name string, secondFactor any) *unstructured.Unstructured {
	spec := map[string]any{"clientID": "portal", "redirectURI": "https://portal.example/auth"}
	if secondFactor != nil {
		spec["secondFactor"] = secondFactor
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "oidc.authn.krateo.io/v1alpha1",
		"kind":       "OIDCConfig",
		"metadata":   map[string]any{"name": name, "namespace": namespace},
		"spec":       spec,
	}}
}

func methods(pairs ...string) []any {
	var out []any
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, map[string]any{"value": pairs[i], "method": pairs[i+1]})
	}
	return out
}

// spec.secondFactor (authn#255): at least one entry names a method that proves a
// second factor (a CEL rule), a value is 1 to 256 characters without whitespace
// and unique, the list holds 1 to 16 entries, and a method is one of the five.
// The apiserver accepts exactly those, and an omitted block.
func TestOIDCConfigSecondFactorValidation(t *testing.T) {
	f := features.New("OIDCConfig spec.secondFactor").
		Assess("valid and invalid", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			dyn, err := dynamic.NewForConfig(cfg.Client().RESTConfig())
			require.NoError(t, err)
			client := dyn.Resource(oidcConfigs).Namespace(namespace)
			i := 0
			create := func(block any) error {
				i++
				_, err := client.Create(ctx, oidcConfig(fmt.Sprintf("sf-%d", i), block), metav1.CreateOptions{})
				return err
			}
			many := func(n int) []any {
				out := methods("v0", "otp")
				for k := 1; k < n; k++ {
					out = append(out, map[string]any{"value": fmt.Sprintf("v%d", k), "method": "password"})
				}
				return out
			}
			require.NoError(t, create(nil), "omitted: the OIDCConfig proves nothing")
			for name, ok := range map[string]any{
				"a one-time code":         map[string]any{"methods": methods("otp", "otp")},
				"a security key":          map[string]any{"methods": methods("pop", "security_key")},
				"a brokered factor":       map[string]any{"methods": methods("brokered-mfa", "external_second_factor")},
				"a proving one among all": map[string]any{"methods": methods("pwd", "password", "b", "external_idp", "otp", "otp")},
				"another claim":           map[string]any{"claim": "auth_methods", "methods": methods("totp", "otp")},
				"a URN":                   map[string]any{"methods": methods("http://schemas.microsoft.com/claims/multipleauthn", "external_second_factor")},
				"256 characters":          map[string]any{"methods": methods(strings.Repeat("a", 256), "otp")},
				"16 entries":              map[string]any{"methods": many(16)},
				"stepUp Require":          map[string]any{"stepUp": "Require", "methods": methods("otp", "otp")},
				"stepUp Record":           map[string]any{"stepUp": "Record", "methods": methods("otp", "otp")},
			} {
				require.NoError(t, create(ok), "%s must be accepted", name)
			}
			for name, bad := range map[string]any{
				"only a password":      map[string]any{"methods": methods("pwd", "password")},
				"no proving method":    map[string]any{"methods": methods("pwd", "password", "b", "external_idp")},
				"no methods":           map[string]any{"methods": []any{}},
				"methods missing":      map[string]any{"claim": "amr"},
				"an unknown method":    map[string]any{"methods": methods("otp", "hardware_key")},
				"an empty value":       map[string]any{"methods": methods("", "otp")},
				"a value with a space": map[string]any{"methods": methods("o tp", "otp")},
				"a value with a tab":   map[string]any{"methods": methods("o\ttp", "otp")},
				"257 characters":       map[string]any{"methods": methods(strings.Repeat("a", 257), "otp")},
				"a value twice":        map[string]any{"methods": methods("otp", "otp", "otp", "password")},
				"17 entries":           map[string]any{"methods": many(17)},
				"an empty claim":       map[string]any{"claim": "", "methods": methods("otp", "otp")},
				"another stepUp":       map[string]any{"stepUp": "record", "methods": methods("otp", "otp")},
			} {
				require.Error(t, create(bad), "%s must be refused", name)
			}
			return ctx
		}).Feature()
	testenv.Test(t, f)
}

// spec.onlyAllowedGroups: false or omitted is accepted with or without
// allowedGroups; true needs at least one allowedGroups entry (a CEL rule); the
// field defaults to false.
func TestOIDCConfigOnlyAllowedGroupsValidation(t *testing.T) {
	f := features.New("OIDCConfig spec.onlyAllowedGroups").
		Assess("valid and invalid", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			dyn, err := dynamic.NewForConfig(cfg.Client().RESTConfig())
			require.NoError(t, err)
			client := dyn.Resource(oidcConfigs).Namespace(namespace)
			i := 0
			create := func(only any, allowed []any) (*unstructured.Unstructured, error) {
				i++
				o := oidcConfig(fmt.Sprintf("oag-%d", i), nil)
				if only != nil {
					_ = unstructured.SetNestedField(o.Object, only, "spec", "onlyAllowedGroups")
				}
				if allowed != nil {
					_ = unstructured.SetNestedSlice(o.Object, allowed, "spec", "allowedGroups")
				}
				return client.Create(ctx, o, metav1.CreateOptions{})
			}
			got, err := create(nil, nil)
			require.NoError(t, err, "omitted")
			v, found, _ := unstructured.NestedBool(got.Object, "spec", "onlyAllowedGroups")
			require.True(t, found && !v, "the field defaults to false")
			for name, tc := range map[string]struct {
				only    any
				allowed []any
			}{
				"false, no groups":       {false, nil},
				"false, groups":          {false, []any{"/devs"}},
				"true, one group":        {true, []any{"/devs"}},
				"true, several groups":   {true, []any{"/devs", "/admins"}},
				"omitted, groups":        {nil, []any{"/devs"}},
				"true, with a bare name": {true, []any{"admins"}},
			} {
				_, err := create(tc.only, tc.allowed)
				require.NoError(t, err, "%s must be accepted", name)
			}
			for name, tc := range map[string]struct {
				only    any
				allowed []any
			}{
				"true, no groups":      {true, nil},
				"true, an empty list":  {true, []any{}},
				"true, an empty entry": {true, []any{""}},
				"not a boolean":        {"yes", []any{"/devs"}},
			} {
				_, err := create(tc.only, tc.allowed)
				require.Error(t, err, "%s must be refused", name)
			}
			return ctx
		}).Feature()
	testenv.Test(t, f)
}
