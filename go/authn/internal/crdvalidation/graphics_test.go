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
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/e2e-framework/pkg/envconf"
	"sigs.k8s.io/e2e-framework/pkg/features"
)

// spec.graphics.displayNameParams: at most 10 texts of at most 200 characters,
// each with a name of 1 to 63. Unset and empty are both accepted.
func TestGraphicsDisplayNameParamsValidation(t *testing.T) {
	f := features.New("spec.graphics.displayNameParams").
		Assess("valid and invalid", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			dyn, err := dynamic.NewForConfig(cfg.Client().RESTConfig())
			require.NoError(t, err)
			i := 0
			create := func(params any) error {
				i++
				o := oidcConfig(fmt.Sprintf("params-%d", i), nil)
				graphics := map[string]any{"icon": "key", "displayName": "Sign in", "backgroundColor": "#fff", "textColor": "#000"}
				if params != nil {
					graphics["displayNameParams"] = params
				}
				o.Object["spec"].(map[string]any)["graphics"] = graphics
				_, err := dyn.Resource(oidcConfigs).Namespace(namespace).Create(ctx, o, metav1.CreateOptions{})
				return err
			}
			many := func(n int) map[string]any {
				out := map[string]any{}
				for k := range n {
					out[fmt.Sprintf("p%d", k)] = "v"
				}
				return out
			}
			for name, ok := range map[string]any{
				"unset":      nil,
				"empty":      map[string]any{},
				"a name":     map[string]any{"name": "Keycloak"},
				"empty text": map[string]any{"name": ""},
				"the limits": map[string]any{strings.Repeat("k", 63): strings.Repeat("é", 200)},
				"10":         many(10),
			} {
				require.NoError(t, create(ok), name)
			}
			for name, bad := range map[string]any{
				"11":              many(11),
				"a long text":     map[string]any{"name": strings.Repeat("v", 201)},
				"a long name":     map[string]any{strings.Repeat("k", 64): "v"},
				"an empty name":   map[string]any{"": "v"},
				"a number":        map[string]any{"name": int64(1)},
				"a list of texts": []any{"Keycloak"},
			} {
				require.ErrorContains(t, create(bad), "displayNameParams", name)
			}
			return ctx
		}).Feature()
	testenv.Test(t, f)
}
