package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

// docs splits rendered YAML into its objects, each as a generic map.
func docs(t *testing.T, rendered string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, d := range strings.Split(rendered, "\n---\n") {
		var m map[string]any
		require.NoError(t, yaml.Unmarshal([]byte(d), &m), d)
		if len(m) > 0 {
			out = append(out, m)
		}
	}
	return out
}

func meta(d map[string]any) (kind, name, ns string) {
	m, _ := d["metadata"].(map[string]any)
	kind, _ = d["kind"].(string)
	name, _ = m["name"].(string)
	ns, _ = m["namespace"].(string)
	return
}

// Off by default: no namespace, no Role, and no key in the ConfigMap.
func TestChartLoginTimesIsOffByDefault(t *testing.T) {
	out, err := renderChart(t)
	require.NoError(t, err, out)
	assert.NotContains(t, out, "login-times")
	assert.NotContains(t, out, "AUTHN_LOGIN_TIMES_NAMESPACE")
}

// authn's rights for the sign-in times are what the design says and no more:
// in that namespace only, ConfigMaps, Roles and RoleBindings, get, create and
// update, no other verb and no other resource, bound to authn's
// ServiceAccount; nothing cluster-scoped is added, and the ConfigMap
// carries the namespace for the binary.
func TestChartLoginTimesGrantsAuthnExactlyThat(t *testing.T) {
	base, err := renderChart(t)
	require.NoError(t, err, base)
	out, err := renderChart(t, "loginTimes.namespace=logins")
	require.NoError(t, err, out)

	assert.Contains(t, out, `AUTHN_LOGIN_TIMES_NAMESPACE: "logins"`)

	// Every object the value adds, by kind and scope.
	have := map[string]bool{}
	for _, d := range docs(t, base) {
		k, n, ns := meta(d)
		have[k+"/"+ns+"/"+n] = true
	}
	var added []string
	var role, binding map[string]any
	for _, d := range docs(t, out) {
		k, n, ns := meta(d)
		if have[k+"/"+ns+"/"+n] {
			continue
		}
		added = append(added, k+"/"+ns+"/"+n)
		switch k {
		case "Role":
			role = d
		case "RoleBinding":
			binding = d
		case "ClusterRole", "ClusterRoleBinding":
			t.Errorf("the value adds a cluster-scoped %s %s", k, n)
		}
	}
	assert.ElementsMatch(t, []string{
		"Namespace//logins",
		"Role/logins/authn-login-times",
		"RoleBinding/logins/authn-login-times",
	}, added)

	require.NotNil(t, role)
	b, _ := yaml.Marshal(role)
	var r rbacv1.Role
	require.NoError(t, yaml.Unmarshal(b, &r))
	assert.Equal(t, []rbacv1.PolicyRule{
		{APIGroups: []string{""}, Resources: []string{"configmaps"}, Verbs: []string{"get", "create", "update"}},
		{APIGroups: []string{"rbac.authorization.k8s.io"}, Resources: []string{"roles", "rolebindings"}, Verbs: []string{"get", "create", "update"}},
	}, r.Rules, "anything wider fails this")
	for _, rule := range r.Rules {
		assert.Empty(t, rule.ResourceNames)
		assert.Empty(t, rule.NonResourceURLs)
		assert.NotContains(t, rule.Verbs, "*")
		assert.NotContains(t, rule.Verbs, "delete")
		assert.NotContains(t, rule.Verbs, "list")
		assert.NotContains(t, rule.Verbs, "escalate")
		assert.NotContains(t, rule.Verbs, "bind")
		assert.NotContains(t, rule.Resources, "secrets")
	}

	require.NotNil(t, binding)
	b, _ = yaml.Marshal(binding)
	var rb rbacv1.RoleBinding
	require.NoError(t, yaml.Unmarshal(b, &rb))
	assert.Equal(t, "authn-login-times", rb.RoleRef.Name)
	assert.Equal(t, "Role", rb.RoleRef.Kind)
	require.Len(t, rb.Subjects, 1)
	assert.Equal(t, "ServiceAccount", rb.Subjects[0].Kind)
	assert.Equal(t, "authn", rb.Subjects[0].Name)
}

// The value is the one source: the env key refuses a second writer, and the
// schema refuses what isn't a namespace name.
func TestChartLoginTimesValue(t *testing.T) {
	out, err := renderChart(t, "env.AUTHN_LOGIN_TIMES_NAMESPACE=x")
	require.Error(t, err, out)
	assert.Contains(t, out, "set loginTimes.namespace instead")

	for _, bad := range []string{"Logins", "a_b", "-x", "x-"} {
		out, err := renderChart(t, "loginTimes.namespace="+bad)
		assert.Error(t, err, "%q rendered:\n%s", bad, out)
	}
	out, err = renderChart(t, "loginTimes.namespace=")
	require.NoError(t, err, out)
	assert.NotContains(t, out, "login-times")
}
