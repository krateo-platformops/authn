package main

import (
	"strings"
	"testing"

	"github.com/krateo-platformops/authn/internal/people"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
	"sigs.k8s.io/yaml"
)

// Off by default: nothing is rendered, the ConfigMap has no key, and the
// release is as it was.
//
// okf-feature: person-objects
func TestChartPeopleIsOffByDefault(t *testing.T) {
	out, err := renderChart(t)
	require.NoError(t, err, out)
	assert.NotContains(t, out, "person.authn.krateo.io")
	assert.NotContains(t, out, "AUTHN_PEOPLE_NAMESPACE")
	assert.NotContains(t, out, "ValidatingAdmissionPolicy")

	out, err = renderChart(t, "people.namespace=")
	require.NoError(t, err, out)
	assert.NotContains(t, out, "person.authn.krateo.io")
}

// What the value adds: the namespace, authn's Role and its binding, a reader
// Role bound to nobody, and the admission policy with its binding; nothing
// cluster-scoped besides the policy and its binding.
//
// okf-feature: person-objects
func TestChartPeopleGrantsAuthnExactlyThat(t *testing.T) {
	base, err := renderChart(t)
	require.NoError(t, err, base)
	out, err := renderChart(t, "people.namespace=people")
	require.NoError(t, err, out)
	assert.Contains(t, out, `AUTHN_PEOPLE_NAMESPACE: "people"`)

	have := map[string]bool{}
	for _, d := range docs(t, base) {
		k, n, ns := meta(d)
		have[k+"/"+ns+"/"+n] = true
	}
	var added []string
	byName := map[string]map[string]any{}
	for _, d := range docs(t, out) {
		k, n, ns := meta(d)
		if have[k+"/"+ns+"/"+n] {
			continue
		}
		added = append(added, k+"/"+ns+"/"+n)
		byName[k+"/"+n] = d
		if k == "ClusterRole" || k == "ClusterRoleBinding" {
			t.Errorf("the value adds a cluster-scoped %s %s", k, n)
		}
	}
	assert.ElementsMatch(t, []string{
		"Namespace//people",
		"Role/people/authn-people",
		"RoleBinding/people/authn-people",
		"Role/people/authn-people-reader",
		"ValidatingAdmissionPolicy//authn-people-writers",
		"ValidatingAdmissionPolicyBinding//authn-people-writers",
	}, added)

	rules := func(d map[string]any) []rbacv1.PolicyRule {
		b, _ := yaml.Marshal(d)
		var r rbacv1.Role
		require.NoError(t, yaml.Unmarshal(b, &r))
		return r.Rules
	}
	assert.Equal(t, people.AuthnRules(), rules(byName["Role/authn-people"]), "anything wider, or narrower, fails this")
	assert.Equal(t, people.ReaderRules(), rules(byName["Role/authn-people-reader"]))
	for _, r := range people.AuthnRules() {
		assert.NotContains(t, r.Verbs, "*")
		assert.NotContains(t, r.Verbs, "patch")
		assert.Equal(t, []string{"person.authn.krateo.io"}, r.APIGroups)
	}

	b, _ := yaml.Marshal(byName["RoleBinding/authn-people"])
	var rb rbacv1.RoleBinding
	require.NoError(t, yaml.Unmarshal(b, &rb))
	assert.Equal(t, "authn-people", rb.RoleRef.Name)
	require.Len(t, rb.Subjects, 1)
	assert.Equal(t, "ServiceAccount", rb.Subjects[0].Kind)
	assert.Equal(t, "authn", rb.Subjects[0].Name)
	for _, d := range docs(t, out) {
		if k, n, _ := meta(d); k == "RoleBinding" && n == "authn-people-reader" {
			t.Errorf("the reader Role is bound to somebody")
		}
	}
}

// The policy names authn's own ServiceAccount, and only the people CRs.
func TestChartPeoplePolicyNamesAuthnsServiceAccount(t *testing.T) {
	out, err := renderChart(t, "people.namespace=people")
	require.NoError(t, err, out)
	var policy, binding map[string]any
	for _, d := range docs(t, out) {
		switch k, _, _ := meta(d); k {
		case "ValidatingAdmissionPolicy":
			policy = d
		case "ValidatingAdmissionPolicyBinding":
			binding = d
		}
	}
	require.NotNil(t, policy)
	b, _ := yaml.Marshal(policy)
	text := string(b)
	assert.Contains(t, text, "system:serviceaccount:default:authn", "authn's own ServiceAccount, in the release's namespace")
	assert.Contains(t, text, "person.authn.krateo.io")
	assert.Contains(t, text, "Reserved", "authn's own delete only for a reservation")
	for _, op := range []string{"CREATE", "UPDATE", "DELETE"} {
		assert.Contains(t, text, op)
	}
	assert.Contains(t, text, "failurePolicy: Fail")

	require.NotNil(t, binding)
	b, _ = yaml.Marshal(binding)
	assert.Contains(t, string(b), "kubernetes.io/metadata.name: people")
	assert.Contains(t, string(b), "Deny")
}

// Nobody deletes a Blocked object, so nobody deletes a retired one, which is
// Blocked: authn and every administrator included. What the expressions decide is
// tested on a real apiserver (hack/people-policy).
func TestChartPeoplePolicyDeletes(t *testing.T) {
	out, err := renderChart(t, "people.namespace=people")
	require.NoError(t, err, out)
	var policy struct {
		Spec struct {
			Validations []struct {
				Expression string `json:"expression"`
			} `json:"validations"`
		} `json:"spec"`
	}
	for _, d := range docs(t, out) {
		if k, _, _ := meta(d); k == "ValidatingAdmissionPolicy" {
			b, _ := yaml.Marshal(d)
			require.NoError(t, yaml.Unmarshal(b, &policy))
		}
	}
	var got []string
	for _, v := range policy.Spec.Validations {
		got = append(got, v.Expression)
	}
	assert.Equal(t, []string{
		`request.operation == 'DELETE' ? (request.userInfo.username != "system:serviceaccount:default:authn" || ` +
			`(has(oldObject.status) && has(oldObject.status.state) && oldObject.status.state == 'Reserved')) : request.userInfo.username == "system:serviceaccount:default:authn"`,
		`request.operation != 'DELETE' || !(has(oldObject.status) && has(oldObject.status.state) && oldObject.status.state == 'Blocked') ` +
			`|| request.userInfo.username == 'system:serviceaccount:kube-system:namespace-controller'`,
	}, got)
}

// An older Kubernetes has no ValidatingAdmissionPolicy: the chart says so
// rather than leave the objects unprotected.
func TestChartPeopleNeedsKubernetes130(t *testing.T) {
	out, err := renderChartWith(t, []string{"--kube-version", "1.29.0"}, "people.namespace=people")
	require.Error(t, err, out)
	assert.Contains(t, out, "Kubernetes 1.30 or later")

	out, err = renderChartWith(t, []string{"--kube-version", "1.30.0"}, "people.namespace=people")
	require.NoError(t, err, out)
	out, err = renderChartWith(t, []string{"--kube-version", "1.29.0"})
	require.NoError(t, err, "with the value unset an older cluster is unaffected: %s", out)
}

// The value is the one source: the env key refuses a second writer, and the
// schema refuses what isn't a namespace name.
func TestChartPeopleValue(t *testing.T) {
	out, err := renderChart(t, "env.AUTHN_PEOPLE_NAMESPACE=x")
	require.Error(t, err, out)
	assert.Contains(t, out, "set people.namespace instead")
	for _, bad := range []string{"People", "a_b", "-x", "x-"} {
		out, err := renderChart(t, "people.namespace="+bad)
		assert.Error(t, err, "%q rendered:\n%s", bad, out)
	}
}

// includeGroups renders one more key, only with the namespace set, and is
// refused as an env key too.
func TestChartPeopleIncludeGroups(t *testing.T) {
	out, err := renderChart(t, "people.namespace=people")
	require.NoError(t, err, out)
	assert.NotContains(t, out, "AUTHN_PEOPLE_INCLUDE_GROUPS", "off by default")

	out, err = renderChart(t, "people.namespace=people", "people.includeGroups=true")
	require.NoError(t, err, out)
	assert.Contains(t, out, `AUTHN_PEOPLE_INCLUDE_GROUPS: "true"`)

	out, err = renderChart(t, "people.includeGroups=true")
	require.NoError(t, err, out)
	assert.NotContains(t, out, "AUTHN_PEOPLE_INCLUDE_GROUPS", "nothing is written without the namespace")

	out, err = renderChart(t, "people.namespace=people", "env.AUTHN_PEOPLE_INCLUDE_GROUPS=yes")
	require.Error(t, err, out)
	assert.Contains(t, out, "set people.includeGroups instead")

	out, err = renderChart(t, "people.namespace=people", "people.includeGroups=yes-please")
	assert.Error(t, err, "the schema wants a boolean:\n%s", out)
}

func TestChartPeopleIncludeAccount(t *testing.T) {
	for _, off := range [][]string{{"people.namespace=people"}, {"people.namespace=people", "people.includeGroups=true"}, {"people.includeAccount=true"}} {
		out, err := renderChart(t, off...)
		require.NoError(t, err, out)
		assert.NotContains(t, out, "AUTHN_PEOPLE_INCLUDE_ACCOUNT", "%v", off)
	}
	out, err := renderChart(t, "people.namespace=people", "people.includeAccount=true")
	require.NoError(t, err, out)
	assert.Contains(t, out, `AUTHN_PEOPLE_INCLUDE_ACCOUNT: "true"`)
	assert.NotContains(t, out, "AUTHN_PEOPLE_INCLUDE_GROUPS")

	out, err = renderChart(t, "people.namespace=people", "env.AUTHN_PEOPLE_INCLUDE_ACCOUNT=yes")
	require.Error(t, err, out)
	assert.Contains(t, out, "set people.includeAccount instead")
	out, err = renderChart(t, "people.namespace=people", "people.includeAccount=yes-please")
	assert.Error(t, err, "the schema wants a boolean:\n%s", out)
}

// people.keepOwner reaches authn only when it is on, and is refused without
// people.namespace, where the owner is kept.
func TestChartPeopleKeepOwner(t *testing.T) {
	out, err := renderChart(t, "people.namespace=people")
	require.NoError(t, err, out)
	assert.NotContains(t, out, "AUTHN_PEOPLE_KEEP_OWNER")
	out, err = renderChart(t, "people.namespace=people", "people.keepOwner=true")
	require.NoError(t, err, out)
	assert.Contains(t, out, `AUTHN_PEOPLE_KEEP_OWNER: "true"`)

	out, err = renderChart(t, "people.keepOwner=true")
	require.Error(t, err, out)
	assert.Contains(t, out, "people.keepOwner needs people.namespace")
	out, err = renderChart(t, "people.namespace=people", "env.AUTHN_PEOPLE_KEEP_OWNER=on") // a text: the schema refuses a boolean there
	require.Error(t, err, out)
	assert.Contains(t, out, "set people.keepOwner instead")
	out, err = renderChart(t, "people.namespace=people", "people.keepOwner=yes-please")
	assert.Error(t, err, "the schema wants a boolean:\n%s", out)
}

// Nobody deletes a Blocked person object, an administrator with every right
// and authn included: it is the only record of the block for a person with no
// session Secret. The namespace controller is the one exception, so that
// deleting the namespace doesn't hang. (The behaviour itself is tested on kind
// in CI, hack/people-policy/people-policy.sh.)
func TestChartPeoplePolicyRefusesToDeleteABlockedObject(t *testing.T) {
	out, err := renderChart(t, "people.namespace=people")
	require.NoError(t, err, out)
	var policy map[string]any
	for _, d := range docs(t, out) {
		if k, _, _ := meta(d); k == "ValidatingAdmissionPolicy" {
			policy = d
		}
	}
	require.NotNil(t, policy)
	spec := policy["spec"].(map[string]any)
	var rule map[string]any
	for _, v := range spec["validations"].([]any) {
		m := v.(map[string]any)
		if strings.Contains(m["expression"].(string), "'Blocked'") {
			rule = m
		}
	}
	require.NotNil(t, rule, "a rule about Blocked objects")
	expr := rule["expression"].(string)
	assert.Contains(t, expr, "request.operation != 'DELETE'")
	assert.Contains(t, expr, "oldObject.status.state == 'Blocked'")
	assert.Contains(t, expr, "system:serviceaccount:kube-system:namespace-controller")
	assert.NotContains(t, expr, "authn", "the rule names no exception for authn or for anyone else")
	assert.Contains(t, rule["message"], "unblock")
}

// A namespace that is there already: without the Namespace object everything
// else is rendered as with it. It is kept when the value is changed later.
func TestChartPeopleCreateNamespace(t *testing.T) {
	render := func(sets ...string) map[string]map[string]any {
		out, err := renderChart(t, append([]string{"people.namespace=people", "people.blockedPolicy.mode=report"}, sets...)...)
		require.NoError(t, err, out)
		return chartObjects(t, out)
	}
	with := render()
	assert.Equal(t, with, render("people.createNamespace=true"))
	assert.Equal(t, with, render("people.createNamespace=null"), "values of an older chart")
	ns := with["Namespace//people"]
	require.NotNil(t, ns)
	assert.Equal(t, "keep", ns["metadata"].(map[string]any)["annotations"].(map[string]any)["helm.sh/resource-policy"])

	delete(with, "Namespace//people")
	assert.Equal(t, with, render("people.createNamespace=false"))

	out, err := renderChart(t, "people.createNamespace=false")
	require.NoError(t, err, out)
	assert.NotContains(t, out, "-people")
}
