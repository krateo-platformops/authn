package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The schema's two conditional rules are written as anyOf (authn#267), which a
// CRD generated from the chart keeps, where it drops if/then. For every
// combination of the keys they read, the schema must accept and refuse what the
// template's own checks accept and refuse (the old if/then did): the same chart
// rendered with the schema and without it must end the same way.
func TestChartConditionalRulesAreAnyOf(t *testing.T) {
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
