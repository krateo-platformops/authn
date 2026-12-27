package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// authn writes the status of its own configurations and Users, in its own
// namespace, and nothing else of them.
func TestChartRoleWritesOnlyTheStatus(t *testing.T) {
	out, err := renderChart(t)
	require.NoError(t, err, out)
	written := map[string][]any{}
	for _, d := range docs(t, out) {
		kind, name, _ := meta(d)
		if kind != "Role" && kind != "ClusterRole" {
			continue
		}
		for _, r := range d["rules"].([]any) {
			rule := r.(map[string]any)
			groups, _ := rule["apiGroups"].([]any)
			resources, _ := rule["resources"].([]any)
			for _, g := range groups {
				if !strings.HasSuffix(g.(string), ".authn.krateo.io") {
					continue
				}
				for _, res := range resources {
					key := g.(string) + "/" + res.(string)
					if strings.HasSuffix(key, "/status") {
						assert.Equal(t, "Role", kind, "%s: %s", name, key)
						written[key] = rule["verbs"].([]any)
						continue
					}
					assert.Subset(t, []any{"get", "list", "watch"}, rule["verbs"], "%s: %s", name, key)
				}
			}
		}
	}
	assert.Equal(t, map[string][]any{
		"basic.authn.krateo.io/users/status":        {"update"},
		"oauth.authn.krateo.io/oauthconfigs/status": {"update"},
		"ldap.authn.krateo.io/ldapconfigs/status":   {"update"},
		"oidc.authn.krateo.io/oidcconfigs/status":   {"update"},
	}, written)
}
