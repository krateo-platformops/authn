package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

// clusterRules are the rules of every ClusterRole in out.
func clusterRules(t *testing.T, out string) []rbacv1.PolicyRule {
	t.Helper()
	var rules []rbacv1.PolicyRule
	for _, d := range docs(t, out) {
		if kind, _, _ := meta(d); kind != "ClusterRole" {
			continue
		}
		b, err := yaml.Marshal(d)
		require.NoError(t, err)
		var cr rbacv1.ClusterRole
		require.NoError(t, yaml.Unmarshal(b, &cr))
		rules = append(rules, cr.Rules...)
	}
	return rules
}

// Off by default: nothing is rendered for moving a username.
func TestChartUsernameMoveIsOffByDefault(t *testing.T) {
	plain, err := renderChart(t)
	require.NoError(t, err, plain)
	assert.NotContains(t, plain, "AUTHN_USERNAMES_MOVE")
	assert.NotContains(t, plain, "subjectaccessreviews")
	// Values kept from a release before the setting existed.
	for _, off := range []string{"usernames.move=null", "usernames=null", "usernames.move.stepUpMaxAge=1m"} {
		out, err := renderChart(t, off)
		require.NoError(t, err, out)
		assert.Equal(t, plain, out, off)
	}
}

// On, authn gets exactly one right more, to ask about a caller, and nobody gets
// the right to move a username.
func TestChartUsernameMoveOn(t *testing.T) {
	plain, err := renderChart(t)
	require.NoError(t, err, plain)
	out, err := renderChart(t, "usernames.move.enabled=true")
	require.NoError(t, err, out)
	assert.Contains(t, out, `AUTHN_USERNAMES_MOVE_ENABLED: "true"`)
	assert.Contains(t, out, `AUTHN_USERNAMES_MOVE_STEPUP_MAX_AGE: "5m"`)

	before, after := clusterRules(t, plain), clusterRules(t, out)
	require.Len(t, after, len(before)+1)
	var added []rbacv1.PolicyRule
	for _, r := range after {
		if len(r.APIGroups) == 1 && r.APIGroups[0] == "authorization.k8s.io" {
			added = append(added, r)
		}
		assert.NotContains(t, r.Verbs, "move")
	}
	assert.Equal(t, []rbacv1.PolicyRule{{APIGroups: []string{"authorization.k8s.io"}, Resources: []string{"subjectaccessreviews"}, Verbs: []string{"create"}}}, added)
}

func TestChartUsernameMoveValues(t *testing.T) {
	for _, bad := range []string{"0s", "61m", "2h", "5", "-5m", "1000s"} {
		_, err := renderChart(t, "usernames.move.enabled=true", "usernames.move.stepUpMaxAge="+bad)
		assert.Error(t, err, bad)
	}
	for _, good := range []string{"90s", "60m", "1h"} {
		out, err := renderChart(t, "usernames.move.enabled=true", "usernames.move.stepUpMaxAge="+good)
		require.NoError(t, err, out)
		assert.Contains(t, out, `AUTHN_USERNAMES_MOVE_STEPUP_MAX_AGE: "`+good+`"`)
	}
	for _, key := range []string{"AUTHN_USERNAMES_MOVE_ENABLED", "AUTHN_USERNAMES_MOVE_STEPUP_MAX_AGE"} {
		out, err := renderChart(t, "env."+key+"=x")
		require.Error(t, err)
		assert.Contains(t, out, "set usernames.move instead")
	}
	_, err := renderChart(t, "usernames.move.on=true")
	assert.Error(t, err, "a key it doesn't know")
}
