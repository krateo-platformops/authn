package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

// Off by default: nothing for the break-glass exchange is rendered, and no
// right is granted for it.
func TestChartPAMIsOffByDefault(t *testing.T) {
	out, err := renderChart(t)
	require.NoError(t, err, out)
	assert.NotContains(t, out, "AUTHN_PAM_")
	assert.NotContains(t, out, "breakglass.krateo.io")
	assert.NotContains(t, out, "pam-exchange")
}

// With a credentials namespace, authn gets exactly: get on Grants (a cluster
// rule: they are cluster-scoped), and get and create on Secrets in that one
// namespace. No update, patch, delete, list or watch; no other resource.
func TestChartPAMGrantsAuthnExactlyThat(t *testing.T) {
	out, err := renderChart(t, "pam.credentialsNamespace=krateo-pam-credentials")
	require.NoError(t, err, out)
	assert.Contains(t, out, `AUTHN_PAM_CREDENTIALS_NAMESPACE: "krateo-pam-credentials"`)
	assert.Contains(t, out, `AUTHN_PAM_CERT_SUBJECT_PREFIX: "krateo:pam:user:"`)
	assert.Contains(t, out, `AUTHN_PAM_STEPUP_MAX_AGE: "5m"`)
	assert.Contains(t, out, `AUTHN_PAM_TOKEN_TTL: "10m"`)

	var grantRules, secretRules int
	for _, d := range docs(t, out) {
		kind, name, ns := meta(d)
		b, err := yaml.Marshal(d)
		require.NoError(t, err)
		switch kind {
		case "ClusterRole":
			var cr rbacv1.ClusterRole
			require.NoError(t, yaml.Unmarshal(b, &cr))
			for _, r := range cr.Rules {
				if len(r.APIGroups) == 1 && r.APIGroups[0] == "breakglass.krateo.io" {
					grantRules++
					assert.Equal(t, []string{"grants"}, r.Resources)
					assert.Equal(t, []string{"get"}, r.Verbs, "%s", name)
				}
			}
		case "Role":
			if ns != "krateo-pam-credentials" {
				continue
			}
			var role rbacv1.Role
			require.NoError(t, yaml.Unmarshal(b, &role))
			require.Len(t, role.Rules, 1)
			secretRules++
			assert.Equal(t, []string{""}, role.Rules[0].APIGroups)
			assert.Equal(t, []string{"secrets"}, role.Rules[0].Resources)
			assert.ElementsMatch(t, []string{"get", "create"}, role.Rules[0].Verbs)
			assert.Empty(t, role.Rules[0].ResourceNames)
		case "RoleBinding":
			if ns == "krateo-pam-credentials" {
				var rb rbacv1.RoleBinding
				require.NoError(t, yaml.Unmarshal(b, &rb))
				require.Len(t, rb.Subjects, 1)
				assert.Equal(t, "ServiceAccount", rb.Subjects[0].Kind)
			}
		}
	}
	assert.Equal(t, 1, grantRules, "one cluster rule for Grants")
	assert.Equal(t, 1, secretRules, "one Role in the credentials namespace")
}

// With pam.createRole false nothing is rendered in the credentials namespace,
// so the release doesn't need it; the exchange stays on, and so does the read
// of Grants.
func TestChartPAMWithoutTheRole(t *testing.T) {
	out, err := renderChart(t, "pam.credentialsNamespace=krateo-pam-credentials", "pam.createRole=false")
	require.NoError(t, err, out)
	assert.Contains(t, out, `AUTHN_PAM_CREDENTIALS_NAMESPACE: "krateo-pam-credentials"`)
	assert.Contains(t, out, "breakglass.krateo.io")
	for _, d := range docs(t, out) {
		kind, name, ns := meta(d)
		assert.NotEqual(t, "krateo-pam-credentials", ns, "%s %s", kind, name)
	}

	// Values kept from a release before the switch existed don't take authn's rights away.
	out, err = renderChart(t, "pam.credentialsNamespace=krateo-pam-credentials", "pam.createRole=null")
	require.NoError(t, err, out)
	assert.Contains(t, out, "-pam-exchange")
}

// The prefixes can't leave the reserved one, at render time too.
func TestChartPAMRefusesUnreservedPrefixes(t *testing.T) {
	_, err := renderChart(t, "pam.credentialsNamespace=ns", "pam.certGroupPrefix=system:")
	assert.Error(t, err)
	_, err = renderChart(t, "pam.credentialsNamespace=ns", "pam.certSubjectPrefix=admin:")
	assert.Error(t, err)
	out, err := renderChart(t, "pam.credentialsNamespace=ns", "pam.certSubjectPrefix=krateo:pam:u:")
	require.NoError(t, err, out)
}
