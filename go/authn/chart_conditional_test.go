package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The schema's two conditional rules (if/then, which helm reads) accept and
// refuse, for every combination of the keys they read, what the template's own
// checks do: the same chart rendered with the schema and without it must end
// the same way.
func TestChartConditionalRules(t *testing.T) {
	peers := `{"namespaceSelector":{"matchLabels":{"a":"b"}}}`
	for _, tc := range []struct {
		name string
		sets []string
		// refused is what both must say.
		refused bool
	}{
		// edge.clientAddress.enabled x networkPolicy.from x managedExternally
		{"edge off", []string{"edge.clientAddress.enabled=false"}, false},
		{"edge off, managed", []string{"edge.clientAddress.enabled=false", "edge.networkPolicy.managedExternally=true"}, false},
		{"edge on, no peers", []string{"edge.clientAddress.enabled=true"}, true},
		{"edge on, empty peers", []string{"edge.clientAddress.enabled=true", "--set-json=edge.networkPolicy.from=[]"}, true},
		{"edge on, null peers", []string{"edge.clientAddress.enabled=true", "--set-json=edge.networkPolicy.from=null"}, true},
		{"edge on, peers", []string{"edge.clientAddress.enabled=true", "--set-json=edge.networkPolicy.from=[" + peers + "]"}, false},
		{"edge on, managed, no peers", []string{"edge.clientAddress.enabled=true", "edge.networkPolicy.managedExternally=true"}, false},
		{"edge on, managed, peers", []string{"edge.clientAddress.enabled=true", "edge.networkPolicy.managedExternally=true", "--set-json=edge.networkPolicy.from=[" + peers + "]"}, false},
		{"edge on, not managed, peers", []string{"edge.clientAddress.enabled=true", "edge.networkPolicy.managedExternally=false", "--set-json=edge.networkPolicy.from=[" + peers + "]"}, false},
		{"edge on, not managed, no peers", []string{"edge.clientAddress.enabled=true", "edge.networkPolicy.managedExternally=false"}, true},
		// serviceAccount.create x name
		{"sa created", []string{"serviceAccount.create=true"}, false},
		{"sa created, named", []string{"serviceAccount.create=true", "serviceAccount.name=x"}, false},
		{"sa not created, no name", []string{"serviceAccount.create=false"}, true},
		{"sa not created, empty name", []string{"serviceAccount.create=false", "serviceAccount.name="}, true},
		{"sa not created, named", []string{"serviceAccount.create=false", "serviceAccount.name=x"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var sets, jsons []string
			for _, s := range tc.sets {
				if len(s) > 11 && s[:11] == "--set-json=" {
					jsons = append(jsons, s[11:])
				} else {
					sets = append(sets, s)
				}
			}
			var flags []string
			for _, j := range jsons {
				flags = append(flags, "--set-json", j)
			}
			withSchema, errSchema := renderChartWith(t, flags, sets...)
			_, errTemplate := renderChartWith(t, append([]string{"--skip-schema-validation"}, flags...), sets...)
			assert.Equal(t, tc.refused, errTemplate != nil, "the template alone")
			assert.Equal(t, tc.refused, errSchema != nil, "with the schema: %s", withSchema)
			if tc.refused {
				// The schema itself says no, not only the template behind it: a schema
				// that let it through would still be caught by the template's fail.
				assert.Contains(t, withSchema, "schema", "helm's schema error: %s", withSchema)
			}
		})
	}
}

// A CRD generated from the schema drops if/then (authn#267), so every object of
// the schema that has one must also state its rule as x-kubernetes-validations,
// with a message. hack/chart-crd tries the rules on a real apiserver.
func TestChartConditionalRulesReachTheGeneratedCRD(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "helm", "authn", "values.schema.json"))
	require.NoError(t, err)
	var schema any
	require.NoError(t, json.Unmarshal(b, &schema))
	found := 0
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch n := v.(type) {
		case map[string]any:
			if _, ok := n["if"]; ok {
				found++
				rules, _ := n["x-kubernetes-validations"].([]any)
				require.NotEmpty(t, rules, "%s has an if/then and no x-kubernetes-validations", path)
				for _, r := range rules {
					rule, _ := r.(map[string]any)
					assert.NotEmpty(t, rule["rule"], path)
					assert.NotEmpty(t, rule["message"], path)
				}
			}
			for k, c := range n {
				walk(path+"/"+k, c)
			}
		case []any:
			for _, c := range n {
				walk(path, c)
			}
		}
	}
	walk("", schema)
	assert.Equal(t, 2, found, "the edge rule and the ServiceAccount rule")
}
