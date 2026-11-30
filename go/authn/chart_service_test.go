package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The Service renders metadata.annotations only when service.annotations has
// content. A null `annotations:` key in the desired manifest makes Helm's
// three-way patch delete the live annotations, and a cloud provider that
// writes its own (GKE's cloud.google.com/neg) writes them back: an upgrade
// loop under a controller that reconciles the release.
func TestChartServiceAnnotationsKeyOnlyWithContent(t *testing.T) {
	metadata := func(t *testing.T, sets ...string) string {
		t.Helper()
		out, err := renderChart(t, sets...)
		require.NoError(t, err, out)
		svc := topLevelDoc(out, "Service", "authn")
		require.NotEmpty(t, svc, out)
		head, _, ok := strings.Cut(svc, "\nspec:\n")
		require.True(t, ok, svc)
		return head + "\n"
	}

	t.Run("default values render no annotations key", func(t *testing.T) {
		assert.NotContains(t, metadata(t), "annotations")
	})
	t.Run("set annotations are rendered exactly", func(t *testing.T) {
		md := metadata(t, "service.annotations.a=b")
		assert.Contains(t, md, "\n  annotations:\n    a: b\n")
		assert.Equal(t, 1, strings.Count(md, "annotations:"))
	})
}
