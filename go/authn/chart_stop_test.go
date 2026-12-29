package main

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Kubernetes kills a pod at the end of its grace period, so the chart's is longer
// than all that authn does when it stops.
func TestChartGivesAuthnTheTimeToStop(t *testing.T) {
	const grace = 60 * time.Second
	assert.Greater(t, grace, stopWithin+flushTimeout)
	assert.Greater(t, flushTimeout, auditFlushTimeout, "the metrics carry the count of what was not delivered")

	line := fmt.Sprintf("terminationGracePeriodSeconds: %d\n", int(grace.Seconds()))
	for _, flags := range [][]string{nil, {"--set-json", "terminationGracePeriodSeconds=null"}} {
		out, err := renderChartWith(t, flags)
		require.NoError(t, err, out)
		assert.Contains(t, out, line, "%v", flags)
	}
	out, err := renderChartWith(t, []string{"--set-json", "terminationGracePeriodSeconds=90"})
	require.NoError(t, err, out)
	assert.Contains(t, out, "terminationGracePeriodSeconds: 90\n")
	for _, bad := range []string{"10", `"60"`} {
		_, err := renderChartWith(t, []string{"--set-json", "terminationGracePeriodSeconds=" + bad})
		assert.Error(t, err, bad)
	}
}
