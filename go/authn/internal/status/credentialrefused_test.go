package status

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A policy's refusal is a 403 whose cause is CredentialRefused, the declared
// code the cause's policyCode, and its text fixed: the private class never
// reaches the body.
func TestCredentialRefusedStatus(t *testing.T) {
	private := errors.New("creating the credential Secret: Bad Request (400)")
	for _, tc := range []struct{ declared, code string }{{"trial-expired", "trial-expired"}, {"", ""}} {
		err := IssueFailure("clientconfig", PolicyRefused(tc.declared, private))
		st := FromError(err)
		assert.Equal(t, 403, st.Code)
		require.Len(t, st.Details.Causes, 1)
		assert.Equal(t, CauseCredentialRefused, st.Details.Causes[0].Type)
		assert.Equal(t, CredentialRefusedText, st.Details.Causes[0].Message)
		assert.Equal(t, tc.code, st.Details.Causes[0].PolicyCode)

		b, mErr := json.Marshal(st)
		require.NoError(t, mErr)
		assert.NotContains(t, string(b), "Bad Request")
		if tc.code == "" {
			assert.NotContains(t, string(b), `"policyCode"`)
		}
		t.Log(string(b))
	}
}
