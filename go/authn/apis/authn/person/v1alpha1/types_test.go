package v1alpha1

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Not known, none and some groups stay three different things through the Go type.
func TestIssuedGroupsKeepsItsThreeStates(t *testing.T) {
	for name, text := range map[string]string{
		"not known":  `{"state":"Active"}`,
		"none":       `{"state":"Active","issuedGroups":[]}`,
		"some":       `{"state":"Active","issuedGroups":["devs"]}`,
		"incomplete": `{"state":"Active","issuedGroups":[],"issuedGroupsIncomplete":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			var s PersonStatus
			require.NoError(t, json.Unmarshal([]byte(text), &s))
			out, err := json.Marshal(s.DeepCopy())
			require.NoError(t, err)
			assert.Equal(t, text, string(out))
		})
	}
}
