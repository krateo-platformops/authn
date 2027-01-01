package main

import (
	"testing"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func configMapData(t *testing.T, rendered string) map[string]any {
	t.Helper()
	for _, d := range docs(t, rendered) {
		if k, _, _ := meta(d); k == "ConfigMap" {
			if data, ok := d["data"].(map[string]any); ok {
				if _, ok := data["AUTHN_PORT"]; ok {
					return data
				}
			}
		}
	}
	t.Fatal("no authn ConfigMap rendered")
	return nil
}

// The defaults reserve nothing and need no full path: the two keys are new and
// the rest of the ConfigMap is what it was.
//
// okf-feature: reserved-group-names
func TestChartGroupsDefaults(t *testing.T) {
	out, err := renderChart(t)
	require.NoError(t, err, out)
	data := configMapData(t, out)
	assert.Equal(t, "[]", data["AUTHN_RESERVED_GROUPS"])
	assert.Equal(t, "false", data["AUTHN_REQUIRE_FULL_PATH"])
	g, err := loadGroupNames(data["AUTHN_RESERVED_GROUPS"].(string), false)
	require.NoError(t, err)
	assert.False(t, g.RequireFullPath())
}

// What the chart renders is what authn loads, entry for entry: a name with a
// space, a leading slash and a prefix survive the trip, and the switch too.
//
// okf-feature: reserved-group-names
func TestChartGroupsRenderWhatAuthnLoads(t *testing.T) {
	out, err := renderChartWith(t, []string{"--set-json", `groups.reserved=["viewers","ops:","/x","Domain Admins","a\"b"]`, "--set", "groups.requireFullPath=true"})
	require.NoError(t, err, out)
	data := configMapData(t, out)
	assert.Equal(t, `["viewers","ops:","/x","Domain Admins","a\"b"]`, data["AUTHN_RESERVED_GROUPS"])
	assert.Equal(t, "true", data["AUTHN_REQUIRE_FULL_PATH"])
	g, err := loadGroupNames(data["AUTHN_RESERVED_GROUPS"].(string), true)
	require.NoError(t, err)
	assert.True(t, g.RequireFullPath())
}

// The schema refuses what authn refuses to start with.
func TestChartGroupsSchemaRefusesABadEntry(t *testing.T) {
	for name, entries := range map[string]string{
		"empty": `[""]`, "blank": `["  "]`, "leading space": `[" ops:"]`, "trailing space": `["ops: "]`,
		"control": `["a\u0007b"]`, "newline": `["a\n"]`, "lone colon": `[":"]`, "lone slash": `["/"]`, "slash colon": `["/:"]`,
		"not a string": `[1]`, "a good one and a bad one": `["viewers",""]`,
	} {
		out, err := renderChartWith(t, []string{"--set-json", "groups.reserved=" + entries})
		require.Error(t, err, name)
		assert.Contains(t, out, "groups", name)
		// Whatever the schema refuses, authn refuses to start with too.
		_, loadErr := loadGroupNames(entries, false)
		assert.Error(t, loadErr, name)
	}
	for _, entries := range []string{`["viewers"]`, `["ops:"]`, `["/x"]`, `["Domain Admins"]`, `["krateo:loa:"]`, `["x:y/z"]`} {
		out, err := renderChartWith(t, []string{"--set-json", "groups.reserved=" + entries})
		require.NoError(t, err, out)
		_, loadErr := loadGroupNames(entries, false)
		assert.NoError(t, loadErr, entries)
	}
	out, err := renderChart(t, "groups.requireFullPath=maybe")
	require.Error(t, err, out)
	out, err = renderChartWith(t, []string{"--set-json", `groups.other=1`})
	require.Error(t, err, out)
}

// The ConfigMap keys are the chart's: env can't set them as well.
func TestChartGroupsRefuseTheEnvKeys(t *testing.T) {
	for _, k := range []string{"AUTHN_RESERVED_GROUPS", "AUTHN_REQUIRE_FULL_PATH"} {
		out, err := renderChart(t, "env."+k+"=x")
		require.Error(t, err, k)
		assert.Contains(t, out, "a ConfigMap can't hold the key twice")
	}
}

// The group the chart binds for authn's own identity (read access to RESTActions) is the one an identity source
// may never assert (kubeconfig.SelfGroup).
func TestChartBindsAuthnsOwnGroup(t *testing.T) {
	out, err := renderChart(t)
	require.NoError(t, err, out)
	var bound []string
	for _, d := range docs(t, out) {
		if k, _, _ := meta(d); k != "ClusterRoleBinding" {
			continue
		}
		subjects, _ := d["subjects"].([]any)
		for _, s := range subjects {
			m, _ := s.(map[string]any)
			if m["kind"] == "Group" {
				bound = append(bound, m["name"].(string))
			}
		}
	}
	assert.Equal(t, []string{kubeconfig.SelfGroup}, bound)
}
