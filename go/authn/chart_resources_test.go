package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The defaults request memory and CPU and limit neither: a limit would have to
// fit every number of users. The caller's own values are added to them, and
// null takes them out.
func TestChartResources(t *testing.T) {
	out, err := renderChart(t)
	require.NoError(t, err, out)
	assert.Contains(t, out, "          resources:\n            requests:\n              cpu: 100m\n              memory: 64Mi\n          volumeMounts:")

	out, err = renderChart(t, "resources.requests.memory=160Mi", "resources.limits.memory=256Mi")
	require.NoError(t, err, out)
	assert.Contains(t, out, "            limits:\n              memory: 256Mi\n            requests:\n              cpu: 100m\n              memory: 160Mi\n")

	out, err = renderChart(t, "resources=null")
	require.NoError(t, err, out)
	assert.NotContains(t, out, "memory: 64Mi")
}
