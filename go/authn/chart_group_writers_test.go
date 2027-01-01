package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// groups.writers renders nothing by default, the same two policies when it only
// reports and when it refuses, and refuses a list nobody could work with. What
// the policies decide is tested on a real apiserver (hack/group-writers).
func TestChartGroupWriters(t *testing.T) {
	const writer = `groups.writers.allowed=[{"name":"a","userGroups":["platform"],"names":["*"],"groups":["admins"]}]`
	render := func(flags ...string) (string, error) {
		return renderChartWith(t, append([]string{"--kube-version", "1.34.0"}, flags...))
	}
	out, err := render()
	require.NoError(t, err, out)
	assert.NotContains(t, out, "-writers")

	for mode, actions := range map[string]string{"report": `validationActions: ["Warn","Audit"]`, "refuse": `validationActions: ["Deny"]`} {
		out, err = render("--set", "groups.writers.mode="+mode, "--set-json", writer, "--set-json", `groups.writers.protected=["/Admins"]`)
		require.NoError(t, err, out)
		for _, name := range []string{"-users-writers\"\n", "-mappings-writers\"\n"} {
			assert.Contains(t, out, name, mode)
		}
		assert.Contains(t, out, actions, mode)
		assert.Contains(t, out, `expression: "[\"/Admins\"].map(p, p.lowerAscii())"`, "compared in lower case")
	}

	for value, want := range map[string]bool{"true": true, "false": false} {
		out, err = render("--set", "groups.writers.mode=refuse", "--set-json", strings.Replace(writer, `"names"`, `"mayTakeAway":`+value+`,"names"`, 1))
		require.NoError(t, err, out)
		assert.Equal(t, want, strings.Contains(out, `\"mayTakeAway\":[\"yes\"]`), "mayTakeAway: %s", value)
	}

	out, err = render("--set", "groups.writers.mode=refuse", "--set-json",
		`groups.writers.allowed=[{"name":"a","users":["b"],"names":["*"],"mappingRights":["usernameRetire"]}]`)
	require.NoError(t, err, out)
	assert.Contains(t, out, "['usernameRetire']", "a right like the others")
	assert.Contains(t, out, "== (has(oldObject.spec.usernameRetire) ?", "and a change of it is a change")

	for name, flags := range map[string][]string{
		"nobody is listed":            {"--set", "groups.writers.mode=refuse"},
		"a writer who is nobody":      {"--set", "groups.writers.mode=refuse", "--set-json", `groups.writers.allowed=[{"name":"a","names":["*"],"groups":["x"]}]`},
		"a protected name, no path":   {"--set-json", `groups.writers.protected=["admins"]`},
		"a namespace as a beginning":  {"--set-json", `groups.writers.allowed=[{"name":"a","names":["*"],"userPrefixes":["system:serviceaccount:example:"]}]`},
		"a writer without names":      {"--set-json", `groups.writers.allowed=[{"name":"a","users":["b"]}]`},
		"everybody as a writer":       {"--set-json", `groups.writers.allowed=[{"name":"a","names":["*"],"userGroups":["system:authenticated"]}]`},
		"a mapping right unknown":     {"--set-json", `groups.writers.allowed=[{"name":"a","names":["*"],"users":["b"],"mappingRights":["principal"]}]`},
		"an unknown mode":             {"--set", "groups.writers.mode=on"},
		"a cluster without the kinds": {"--kube-version", "1.29.0", "--set", "groups.writers.mode=refuse", "--set-json", writer},
	} {
		_, err := render(flags...)
		assert.Error(t, err, name)
	}
}

// groups.writers.recordLastRefused adds one MutatingAdmissionPolicy per kind,
// which decides with the validating policy's own expressions, and changes
// nothing else. What it does is tested on a real apiserver
// (hack/group-writers/last-refused.sh).
func TestChartGroupWritersRecordLastRefused(t *testing.T) {
	const (
		writer = `groups.writers.allowed=[{"name":"a","userGroups":["platform"],"names":["*"],"groups":["admins"]}]`
		serves = "admissionregistration.k8s.io/v1/MutatingAdmissionPolicy"
		file   = "templates/group-writers.yaml"
	)
	type policy struct {
		Kind     string `json:"kind"`
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
		Spec struct {
			FailurePolicy      string `json:"failurePolicy"`
			ReinvocationPolicy string `json:"reinvocationPolicy"`
			PolicyName         string `json:"policyName"`
			MatchConstraints   any    `json:"matchConstraints"`
			MatchResources     any    `json:"matchResources"`
			Variables          []struct {
				Name       string `json:"name"`
				Expression string `json:"expression"`
			} `json:"variables"`
			Validations []struct {
				Expression string `json:"expression"`
			} `json:"validations"`
		} `json:"spec"`
	}
	render := func(flags ...string) (string, error) {
		return renderChartWith(t, append([]string{"--namespace", "default", "--kube-version", "1.36.0", "--set-json", writer}, flags...))
	}

	for _, mode := range []string{"report", "refuse"} {
		off, err := render("--show-only", file, "--set", "groups.writers.mode="+mode)
		require.NoError(t, err, off)
		assert.NotContains(t, off, "Mutating", "off by default")
		on, err := render("--show-only", file, "--set", "groups.writers.mode="+mode, "--set", "groups.writers.recordLastRefused=true", "--api-versions", serves)
		require.NoError(t, err, on)

		docs := func(out string) []string {
			all := strings.Split(strings.TrimPrefix(strings.TrimSpace(out), "---\n"), "\n---\n")
			for i, doc := range all {
				all[i] = strings.TrimSpace(doc)
			}
			return all
		}
		byName := map[string]policy{}
		var kept []string
		for _, doc := range docs(on) {
			var p policy
			require.NoError(t, yaml.Unmarshal([]byte(doc), &p), doc)
			byName[p.Kind+" "+p.Metadata.Name] = p
			if !strings.HasPrefix(p.Kind, "Mutating") {
				kept = append(kept, doc)
			}
		}
		require.Len(t, byName, 8, mode)
		assert.Equal(t, docs(off), kept, "the validating policies stay as they are")

		for _, kind := range []string{"users", "mappings"} {
			name := "authn-default-" + kind + "-writers"
			decides, records := byName["ValidatingAdmissionPolicy "+name], byName["MutatingAdmissionPolicy "+name+"-record"]
			binding := byName["MutatingAdmissionPolicyBinding "+name+"-record"]
			assert.Equal(t, "Ignore", records.Spec.FailurePolicy)
			assert.Equal(t, "IfNeeded", records.Spec.ReinvocationPolicy)
			assert.Equal(t, decides.Spec.MatchConstraints, records.Spec.MatchConstraints)
			assert.Equal(t, name+"-record", binding.Spec.PolicyName)
			assert.Equal(t, byName["ValidatingAdmissionPolicyBinding "+name].Spec.MatchResources, binding.Spec.MatchResources)

			// The same variables first, all but the name, which isn't generated yet; then every validation in "allowed".
			require.NotEmpty(t, decides.Spec.Variables)
			require.Greater(t, len(records.Spec.Variables), len(decides.Spec.Variables))
			for i, v := range decides.Spec.Variables {
				assert.Equal(t, v.Name, records.Spec.Variables[i].Name)
				if v.Name != "name" {
					assert.Equal(t, v.Expression, records.Spec.Variables[i].Expression, v.Name)
				}
			}
			require.NotEmpty(t, decides.Spec.Validations)
			var all []string
			for _, v := range decides.Spec.Validations {
				all = append(all, "("+v.Expression+")")
			}
			allowed := records.Spec.Variables[len(decides.Spec.Variables)]
			assert.Equal(t, "allowed", allowed.Name)
			assert.Equal(t, strings.Join(all, " && "), allowed.Expression)
		}
	}

	out, err := render("--set", "groups.writers.recordLastRefused=true")
	require.NoError(t, err, out)
	assert.NotContains(t, out, "Mutating", "nothing with mode off, on any cluster")

	out, err = render("--set", "groups.writers.mode=report", "--set", "groups.writers.recordLastRefused=true")
	require.Error(t, err)
	assert.Contains(t, out+err.Error(), "--api-versions "+serves, "a cluster that doesn't serve the kind")
	_, err = render("--set", "groups.writers.mode=report", "--set", "groups.writers.recordLastRefused=yes")
	assert.Error(t, err, "not a boolean")
}
