package main

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signInLimit reaches authn only when it limits something: without it the
// ConfigMap, and so its checksum, is what it was.
//
// okf-feature: sign-in-limit
func TestChartSignInLimit(t *testing.T) {
	for _, flags := range [][]string{nil, {"--set-json", "signInLimit=null"}, {"--set-json", `signInLimit={"people":0,"services":0}`}} {
		out, err := renderChartWith(t, flags)
		require.NoError(t, err, out)
		assert.NotContains(t, out, "AUTHN_SIGNIN_LIMIT", "%v", flags)
	}

	out, err := renderChartWith(t, []string{"--set-json", `signInLimit={"people":40}`})
	require.NoError(t, err, out)
	assert.Contains(t, out, `AUTHN_SIGNIN_LIMIT_PEOPLE: "40"`)
	assert.NotContains(t, out, "AUTHN_SIGNIN_LIMIT_SERVICES")

	out, err = renderChartWith(t, []string{"--set-json", `signInLimit={"people":40,"services":100000}`})
	require.NoError(t, err, out)
	assert.Contains(t, out, `AUTHN_SIGNIN_LIMIT_SERVICES: "100000"`)

	for _, bad := range []string{`signInLimit={"people":-1}`, `signInLimit={"services":1.5}`, `signInLimit={"people":"40"}`, `signInLimit={"persons":1}`,
		`env={"AUTHN_SIGNIN_LIMIT_PEOPLE":"1"}`, `env={"AUTHN_SIGNIN_LIMIT_SERVICES":"1"}`} {
		_, err := renderChartWith(t, []string{"--set-json", bad})
		assert.Error(t, err, bad)
	}
}
