package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

// blockedPolicyObjects is what people.blockedPolicy adds.
var blockedPolicyObjects = []string{
	"Role/people/authn-blocked-people",
	"RoleBinding/people/authn-blocked-people",
	"ValidatingAdmissionPolicy//authn-blocked-people",
	"ValidatingAdmissionPolicyBinding//authn-blocked-people",
	"ValidatingAdmissionPolicy//authn-blocked-people-writers",
	"ValidatingAdmissionPolicyBinding//authn-blocked-people-writers",
}

// chartObjects are the objects of out by kind, namespace and name.
func chartObjects(t *testing.T, out string) map[string]map[string]any {
	t.Helper()
	objects := map[string]map[string]any{}
	for _, d := range docs(t, out) {
		kind, name, ns := meta(d)
		key := kind + "/" + ns + "/" + name
		require.NotContains(t, objects, key, "rendered twice")
		objects[key] = d
	}
	return objects
}

// chartObject reads one object into its type and refuses a field the type
// doesn't have.
func chartObject[T any](t *testing.T, objects map[string]map[string]any, key string) T {
	t.Helper()
	var v T
	require.Contains(t, objects, key)
	b, err := yaml.Marshal(objects[key])
	require.NoError(t, err)
	require.NoError(t, yaml.UnmarshalStrict(b, &v))
	return v
}

func renderBlockedPolicy(t *testing.T, mode string) map[string]map[string]any {
	t.Helper()
	out, err := renderChart(t, "people.namespace=people", "people.blockedPolicy.mode="+mode)
	require.NoError(t, err, out)
	return chartObjects(t, out)
}

// Off by default: nothing is rendered for it, with and without the Person
// objects, and the guard of the Person objects is as it was.
//
// okf-feature: blocked-people-policy
func TestChartBlockedPolicyIsOffByDefault(t *testing.T) {
	for _, base := range [][]string{nil, {"people.namespace=people"}, {"people.namespace=people", "people.includeGroups=true"}} {
		plain, err := renderChart(t, base...)
		require.NoError(t, err, plain)
		assert.NotContains(t, strings.ToLower(plain), "blockedpeople")
		assert.NotContains(t, plain, "blocked-people")
		assert.NotContains(t, plain, "AUTHN_PEOPLE_BLOCKED_LIST")
		// The last two: values kept from a release before the setting existed.
		for _, off := range []string{"people.blockedPolicy.mode=off", "people.blockedPolicy.mode=null", "people.blockedPolicy=null"} {
			out, err := renderChart(t, append([]string{off}, base...)...)
			require.NoError(t, err, out)
			assert.Equal(t, plain, out, off)
		}
	}
}

// On, it adds its own objects and one key of the ConfigMap, and changes nothing
// else: the policy and the Role of the Person objects are as without it.
//
// okf-feature: blocked-people-policy
func TestChartBlockedPolicyAddsExactlyThat(t *testing.T) {
	const configMap, deployment = "ConfigMap//authn", "Deployment//authn"
	for _, mode := range []string{"report", "refuse"} {
		before, after := renderBlockedPolicy(t, "off"), renderBlockedPolicy(t, mode)
		var added []string
		for key, object := range after {
			if _, there := before[key]; !there {
				added = append(added, key)
				continue
			}
			switch key {
			case configMap:
				data := object["data"].(map[string]any)
				assert.Equal(t, mode, data["AUTHN_PEOPLE_BLOCKED_LIST"])
				delete(data, "AUTHN_PEOPLE_BLOCKED_LIST")
			case deployment:
				for _, d := range []map[string]any{object, before[key]} {
					template := d["spec"].(map[string]any)["template"].(map[string]any)
					delete(template["metadata"].(map[string]any)["annotations"].(map[string]any), "checksum/configmap")
				}
			}
			assert.Equal(t, before[key], object, key)
		}
		assert.ElementsMatch(t, blockedPolicyObjects, added, mode)
		assert.Len(t, after, len(before)+len(added), "nothing is taken away")
	}
}

// Every field of the policy that decides something. What it decides is for a
// real API server.
func TestChartBlockedPolicyRefusesTheListed(t *testing.T) {
	for mode, actions := range map[string][]admissionv1.ValidationAction{
		"report": {admissionv1.Warn, admissionv1.Audit},
		"refuse": {admissionv1.Deny},
	} {
		objects := renderBlockedPolicy(t, mode)
		policy := chartObject[admissionv1.ValidatingAdmissionPolicy](t, objects, "ValidatingAdmissionPolicy//authn-blocked-people")
		ignore, forbidden := admissionv1.Ignore, metav1.StatusReasonForbidden
		assert.Equal(t, admissionv1.ValidatingAdmissionPolicySpec{
			// An error must never refuse every change in the cluster.
			FailurePolicy: &ignore,
			ParamKind:     &admissionv1.ParamKind{APIVersion: "person.authn.krateo.io/v1alpha1", Kind: "BlockedPeople"},
			MatchConstraints: &admissionv1.MatchResources{ResourceRules: []admissionv1.NamedRuleWithOperations{{
				RuleWithOperations: admissionv1.RuleWithOperations{
					Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update, admissionv1.Delete, admissionv1.Connect},
					// "*/*": subresources too, "*" would leave them out.
					Rule: admissionv1.Rule{APIGroups: []string{"*"}, APIVersions: []string{"*"}, Resources: []string{"*/*"}},
				},
			}}},
			// Only certificates authn issued for a person: no component can be refused.
			MatchConditions: []admissionv1.MatchCondition{{
				Name: "issued-by-authn-for-a-person",
				Expression: "has(request.userInfo.groups) && ('krateo:principal:human' in request.userInfo.groups" +
					" || 'krateo:principal:delegated' in request.userInfo.groups)",
			}},
			// The whole name, and no error when the list has no names yet.
			Validations: []admissionv1.Validation{{
				Expression: "!(has(params.spec) && has(params.spec.usernames) && request.userInfo.username in params.spec.usernames)",
				Message:    "AccountBlocked: this account is blocked on this installation; ask an administrator",
				Reason:     &forbidden,
			}},
		}, policy.Spec, mode)

		binding := chartObject[admissionv1.ValidatingAdmissionPolicyBinding](t, objects, "ValidatingAdmissionPolicyBinding//authn-blocked-people")
		allow := admissionv1.AllowAction
		assert.Equal(t, admissionv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName: "authn-blocked-people",
			ParamRef:   &admissionv1.ParamRef{Name: "blocked", Namespace: "people", ParameterNotFoundAction: &allow},
			// No matchResources: the whole cluster.
			ValidationActions: actions,
		}, binding.Spec, mode)
	}
}

// Only authn's ServiceAccount writes the list, and only the namespace
// controller deletes it, in both modes.
func TestChartBlockedPolicyGuardsTheList(t *testing.T) {
	for _, mode := range []string{"report", "refuse"} {
		objects := renderBlockedPolicy(t, mode)
		policy := chartObject[admissionv1.ValidatingAdmissionPolicy](t, objects, "ValidatingAdmissionPolicy//authn-blocked-people-writers")
		fail := admissionv1.Fail
		assert.Equal(t, admissionv1.ValidatingAdmissionPolicySpec{
			FailurePolicy: &fail,
			MatchConstraints: &admissionv1.MatchResources{ResourceRules: []admissionv1.NamedRuleWithOperations{{
				RuleWithOperations: admissionv1.RuleWithOperations{
					Operations: []admissionv1.OperationType{admissionv1.Create, admissionv1.Update, admissionv1.Delete},
					Rule:       admissionv1.Rule{APIGroups: []string{"person.authn.krateo.io"}, APIVersions: []string{"v1alpha1"}, Resources: []string{"blockedpeople"}},
				},
			}}},
			Validations: []admissionv1.Validation{{
				Expression: "request.operation == 'DELETE'" +
					" ? request.userInfo.username == 'system:serviceaccount:kube-system:namespace-controller'" +
					` : request.userInfo.username == "system:serviceaccount:default:authn"`,
				Message: "The list of blocked people is written by authn only, and nobody deletes it.",
			}},
		}, policy.Spec, mode)

		binding := chartObject[admissionv1.ValidatingAdmissionPolicyBinding](t, objects, "ValidatingAdmissionPolicyBinding//authn-blocked-people-writers")
		assert.Equal(t, admissionv1.ValidatingAdmissionPolicyBindingSpec{
			PolicyName:        "authn-blocked-people-writers",
			ValidationActions: []admissionv1.ValidationAction{admissionv1.Deny},
			MatchResources: &admissionv1.MatchResources{NamespaceSelector: &metav1.LabelSelector{
				MatchLabels: map[string]string{"kubernetes.io/metadata.name": "people"},
			}},
		}, binding.Spec, mode)
	}
}

// authn may create the list, and read and change the one named "blocked": no
// list, no watch, no delete, and nobody else gets anything.
func TestChartBlockedPolicyGrantsAuthnExactlyThat(t *testing.T) {
	for _, mode := range []string{"report", "refuse"} {
		objects := renderBlockedPolicy(t, mode)
		role := chartObject[rbacv1.Role](t, objects, "Role/people/authn-blocked-people")
		group, resource := []string{"person.authn.krateo.io"}, []string{"blockedpeople"}
		assert.Equal(t, []rbacv1.PolicyRule{
			{APIGroups: group, Resources: resource, Verbs: []string{"create"}},
			{APIGroups: group, Resources: resource, ResourceNames: []string{"blocked"}, Verbs: []string{"get", "update"}},
		}, role.Rules, mode)

		binding := chartObject[rbacv1.RoleBinding](t, objects, "RoleBinding/people/authn-blocked-people")
		assert.Equal(t, rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "Role", Name: "authn-blocked-people"}, binding.RoleRef)
		assert.Equal(t, []rbacv1.Subject{{Kind: "ServiceAccount", Name: "authn", Namespace: "default"}}, binding.Subjects)
	}
}

// okf-feature: blocked-people-policy
func TestChartBlockedPolicyValues(t *testing.T) {
	for _, mode := range []string{"report", "refuse"} {
		for _, none := range []string{"people.includeGroups=false", "people.namespace="} {
			out, err := renderChart(t, "people.blockedPolicy.mode="+mode, none)
			require.Error(t, err, out)
			assert.Contains(t, out, "people.blockedPolicy.mode is set and people.namespace is empty")
		}
		// The Person objects' own check covers this too.
		out, err := renderChartWith(t, []string{"--kube-version", "1.29.0"}, "people.namespace=people", "people.blockedPolicy.mode="+mode)
		require.Error(t, err, out)
		assert.Contains(t, out, "Kubernetes 1.30 or later")
	}
	for _, bad := range []string{"people.blockedPolicy.mode=on", "people.blockedPolicy.mode=Refuse", "people.blockedPolicy.mode=false", "people.blockedPolicy.enabled=true"} {
		out, err := renderChart(t, "people.namespace=people", bad)
		assert.Error(t, err, "%s rendered:\n%s", bad, out)
	}
	for _, mode := range []string{"off", "refuse"} {
		out, err := renderChart(t, "people.namespace=people", "people.blockedPolicy.mode="+mode, "env.AUTHN_PEOPLE_BLOCKED_LIST=report")
		require.Error(t, err, out)
		assert.Contains(t, out, "set people.blockedPolicy.mode instead")
	}
}
