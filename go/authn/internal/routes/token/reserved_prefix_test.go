package token

import (
	"net/http"
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A client whose group is under a delegation prefix is refused its token by
// the real generator (the chart's start-up check, in main, refuses it earlier);
// a client without such a group gets one.
func TestTokenRefusesTheReservedPrefix(t *testing.T) {
	for _, tc := range []struct {
		groups []string
		code   int
	}{
		{[]string{"ci", "krateo:incident-analysis:tenant-a"}, http.StatusForbidden},
		{[]string{"ci"}, http.StatusOK},
		{[]string{"ci", "krateo:pam:ops"}, http.StatusForbidden}, // built-in reserved prefix
		{[]string{"ci", "krateo:pamx"}, http.StatusOK},
	} {
		r := newRig(t, func(c *Client) { c.Groups = tc.groups })
		real := realgen.New(t, "krateo:incident-analysis:")
		r.gen.real = real
		rec := r.post(grant(), basicHeader("ci-pipeline", goodSecret))
		require.Equal(t, tc.code, rec.Code, rec.Body.String())
		if tc.code == http.StatusForbidden {
			assert.NotContains(t, rec.Body.String(), "access_token")
			assert.Zero(t, real.CSRs())
		}
	}
}
