package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
