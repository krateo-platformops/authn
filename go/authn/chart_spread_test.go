package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// objectOf returns the one object of a kind a rendered chart has, nil for none.
func objectOf(t *testing.T, out, kind string) map[string]any {
	t.Helper()
	var found map[string]any
	for _, o := range docs(t, out) {
		if o["kind"] == kind {
			require.Nil(t, found, "two objects of the kind %s", kind)
			found = o
		}
	}
	return found
}

func podSpecOf(t *testing.T, out string) map[string]any {
	t.Helper()
	d := objectOf(t, out, "Deployment")
	require.NotNil(t, d)
	return d["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
}

// Without the settings, the chart renders neither, and turning them off in
// other words changes nothing.
//
// okf-feature: several-copies
func TestChartSpreadIsOffByDefault(t *testing.T) {
	base, err := renderChart(t)
	require.NoError(t, err, base)
	assert.NotContains(t, podSpecOf(t, base), "topologySpreadConstraints")
	assert.Nil(t, objectOf(t, base, "PodDisruptionBudget"))
	for _, v := range []string{"topologySpreadConstraints=null", "podDisruptionBudget=null", `podDisruptionBudget={"enabled":false,"maxUnavailable":3}`} {
		out, err := renderChartWith(t, []string{"--set-json", v})
		require.NoError(t, err, out)
		assert.Equal(t, base, out, v)
	}
}

// An item without a labelSelector counts the pods the Deployment selects; one
// with its own keeps it. Everything else arrives as written.
//
// okf-feature: several-copies
func TestChartSpreadsThePods(t *testing.T) {
	out, err := renderChartWith(t, []string{"--set-json", `topologySpreadConstraints=[
		{"maxSkew":1,"topologyKey":"kubernetes.io/hostname","whenUnsatisfiable":"DoNotSchedule","matchLabelKeys":["pod-template-hash"]},
		{"maxSkew":2,"topologyKey":"zone","whenUnsatisfiable":"ScheduleAnyway","labelSelector":{"matchLabels":{"a":"b"}}}]`})
	require.NoError(t, err, out)
	own := objectOf(t, out, "Deployment")["spec"].(map[string]any)["selector"]
	require.NotEmpty(t, own)
	assert.Equal(t, []any{
		map[string]any{"maxSkew": 1.0, "topologyKey": "kubernetes.io/hostname", "whenUnsatisfiable": "DoNotSchedule",
			"matchLabelKeys": []any{"pod-template-hash"}, "labelSelector": own},
		map[string]any{"maxSkew": 2.0, "topologyKey": "zone", "whenUnsatisfiable": "ScheduleAnyway",
			"labelSelector": map[string]any{"matchLabels": map[string]any{"a": "b"}}},
	}, podSpecOf(t, out)["topologySpreadConstraints"])
}

// The budget selects the Deployment's pods and always lets one of them go: a
// value that never would is refused.
//
// okf-feature: several-copies
func TestChartDisruptionBudgetNeverBlocksADrain(t *testing.T) {
	for v, want := range map[string]any{`{"enabled":true}`: 1.0, `{"enabled":true,"maxUnavailable":null}`: 1.0, `{"enabled":true,"maxUnavailable":2}`: 2.0} {
		out, err := renderChartWith(t, []string{"--set-json", "podDisruptionBudget=" + v})
		require.NoError(t, err, out)
		b := objectOf(t, out, "PodDisruptionBudget")
		require.NotNil(t, b, v)
		assert.Equal(t, map[string]any{"maxUnavailable": want, "unhealthyPodEvictionPolicy": "AlwaysAllow",
			"selector": objectOf(t, out, "Deployment")["spec"].(map[string]any)["selector"]}, b["spec"], v)
	}
	for _, v := range []string{`{"enabled":true,"maxUnavailable":0}`, `{"enabled":true,"maxUnavailable":"0%"}`, `{"enabled":true,"minAvailable":2}`} {
		out, err := renderChartWith(t, []string{"--set-json", "podDisruptionBudget=" + v})
		assert.Error(t, err, "%s rendered:\n%s", v, out)
		assert.Contains(t, out, "podDisruptionBudget", v)
	}
}
