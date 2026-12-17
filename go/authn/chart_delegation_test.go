package main

import (
	"strings"
	"testing"

	"github.com/krateo-platformops/authn/internal/routes/delegate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var onePolicy = []string{
	"delegation.policies[0].name=incident-analysis",
	"delegation.policies[0].callers.usernames[0]=alert-provider",
	"delegation.policies[0].groupPrefix=krateo:incident-analysis:",
	"delegation.policies[0].namespaces[0]=tenant-.*",
	"delegation.policies[0].ttl=5m",
}

// The chart default is the empty list: no ConfigMap, no mount, no key, and no
// new right. Nothing changes for an install that declares no policy.
func TestChartDelegationPoliciesAreOffByDefault(t *testing.T) {
	out, err := renderChart(t)
	require.NoError(t, err, out)
	assert.NotContains(t, out, "delegation-policies")
	assert.NotContains(t, out, "AUTHN_DELEGATION_POLICIES_FILE")
	for _, d := range docs(t, out) {
		if kind, name, _ := meta(d); kind == "ClusterRole" && !strings.Contains(name, "-group-") {
			for _, r := range d["rules"].([]any) {
				rule := r.(map[string]any)
				if res, _ := rule["resources"].([]any); len(res) == 1 && res[0] == "namespaces" {
					assert.NotNil(t, rule["resourceNames"], "authn reads only its own namespace unless a policy is declared")
				}
			}
		}
	}
}

// A declared policy renders a ConfigMap authn's own parser accepts, mounts it,
// names it in the env, and adds the one right it needs: get on namespaces.
func TestChartDelegationPoliciesRender(t *testing.T) {
	out, err := renderChart(t, onePolicy...)
	require.NoError(t, err, out)
	assert.Contains(t, out, "AUTHN_DELEGATION_POLICIES_FILE: /etc/authn/delegation/policies.json")
	assert.Contains(t, out, "mountPath: /etc/authn/delegation")
	assert.Contains(t, out, "checksum/delegation-policies")

	var configMaps, namespaceGets int
	for _, d := range docs(t, out) {
		kind, name, _ := meta(d)
		switch {
		case kind == "ConfigMap" && strings.HasSuffix(name, "-delegation-policies"):
			configMaps++
			cfg, err := delegate.ParsePolicies([]byte(d["data"].(map[string]any)["policies.json"].(string)))
			require.NoError(t, err)
			require.Len(t, cfg.Policies, 1)
			assert.Equal(t, "krateo:incident-analysis:", cfg.Policies[0].GroupPrefix)
			assert.Equal(t, []string{"alert-provider"}, cfg.Policies[0].Callers.Usernames)
			assert.True(t, cfg.Policies[0].AllowsNamespace("tenant-a"))
			assert.False(t, cfg.Policies[0].AllowsNamespace("kube-system"))
		case kind == "ClusterRole":
			for _, r := range d["rules"].([]any) {
				rule := r.(map[string]any)
				if res, _ := rule["resources"].([]any); len(res) == 1 && res[0] == "namespaces" && rule["resourceNames"] == nil {
					namespaceGets++
					assert.Equal(t, []any{"get"}, rule["verbs"], "get, no list or watch")
				}
			}
		}
	}
	assert.Equal(t, 1, configMaps)
	assert.Equal(t, 1, namespaceGets)
}

// What can't work or would loosen a policy is refused at render.
func TestChartDelegationPoliciesRefuseWhatCantWork(t *testing.T) {
	_, err := renderChart(t, "env.AUTHN_DELEGATION_POLICIES_FILE=/x")
	assert.Error(t, err, "the env key is rendered from the values")

	without := func(prefix string) []string {
		var out []string
		for _, s := range onePolicy {
			if !strings.HasPrefix(s, prefix) {
				out = append(out, s)
			}
		}
		return out
	}
	_, err = renderChart(t, without("delegation.policies[0].callers")...)
	assert.Error(t, err, "a policy no one may use fails the schema")
	_, err = renderChart(t, without("delegation.policies[0].namespaces")...)
	assert.Error(t, err, "a policy with no namespace fails the schema")
	_, err = renderChart(t, without("delegation.policies[0].groupPrefix")...)
	assert.Error(t, err, "a policy with no prefix fails the schema")
	_, err = renderChart(t, append(without("delegation.policies[0].name"), "delegation.policies[0].name=Not_A_Label")...)
	assert.Error(t, err, "a name that isn't a DNS-1123 label fails the schema")
}
