package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The start-up line says how many entries each list has and whether the full
// path is required, and nothing of the names (authn#267).
func TestStartupLineCountsGroupRules(t *testing.T) {
	for _, tc := range []struct {
		name, reserved, second string
		full                   bool
		wantReserved, wantSF   int
	}{
		{"nothing set", "", "", false, 0, 0},
		{"empty lists", "[]", "[]", false, 0, 0},
		{"reserved and full path", `["viewers-secret","ops-secret:"]`, "", true, 2, 0},
		{"second factor", "", `["admins-secret"]`, false, 0, 1},
		{"all", `["a-secret","/b-secret","c-secret:"]`, `["x-secret","y-secret"]`, true, 3, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, err := loadGroupNames(tc.reserved, tc.full)
			require.NoError(t, err)
			g, err = loadSecondFactorGroups(g, tc.second)
			require.NoError(t, err)

			var buf bytes.Buffer
			logGroupRules(zerolog.New(&buf), g, tc.reserved, tc.second)

			var line map[string]any
			require.NoError(t, json.Unmarshal(buf.Bytes(), &line), buf.String())
			assert.Equal(t, "info", line["level"])
			assert.Equal(t, "group name rules", line["message"])
			assert.EqualValues(t, tc.wantReserved, line["reservedGroups"])
			assert.Equal(t, tc.full, line["requireFullPath"])
			assert.EqualValues(t, tc.wantSF, line["secondFactorRequiredGroups"])
			assert.NotContains(t, buf.String(), "secret", "numbers only, never a name")
			assert.Len(t, line, 5, "level, message, and the three fields: nothing else (a count, a switch)")
		})
	}
}

func TestJSONListLen(t *testing.T) {
	assert.Equal(t, 0, jsonListLen(""))
	assert.Equal(t, 0, jsonListLen("  "))
	assert.Equal(t, 0, jsonListLen("not json"))
	assert.Equal(t, 0, jsonListLen(`{"a":1}`))
	assert.Equal(t, 3, jsonListLen(`["a","b","c"]`))
}
