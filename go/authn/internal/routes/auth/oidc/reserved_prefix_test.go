package oidc

import (
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const reservedPrefix = "krateo:incident-analysis:"

// PLANTED CONTROL: an upstream identity provider whose groups claim holds a
// group under a delegation prefix is refused, by the real generator, with no
// credential minted. The same login without it signs in. A prefix that isn't
// krateo: shows the refusal is the reserved-prefix rule, not the older
// krateo:-group rule.
func TestLoginRefusesTheReservedPrefix(t *testing.T) {
	for _, tc := range []struct {
		name, prefix string
		groups       []any
		code         int
	}{
		{"krateo: prefix asserted", reservedPrefix, []any{"devs", reservedPrefix + "tenant-a"}, http.StatusForbidden},
		{"other prefix asserted", "acme:ia:", []any{"devs", "acme:ia:tenant-a"}, http.StatusForbidden},
		{"built-in krateo:pam: group asserted", reservedPrefix, []any{"devs", "krateo:pam:ops"}, http.StatusForbidden},
		{"control: nothing under the prefix", reservedPrefix, []any{"devs"}, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			real := realgen.New(t, tc.prefix)
			rec, _ := loginRequestWith(t, oidcEnv(t, "", map[string]any{"groups": tc.groups}), real)
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			if tc.code == http.StatusForbidden {
				assert.Contains(t, rec.Body.String(), "ReservedGroupNotAllowed")
				assert.NotContains(t, rec.Body.String(), "accessToken")
				assert.Zero(t, real.CSRs(), "no credential was minted")
			}
		})
	}
}

// The step-up is refused the same way.
func TestStepUpRefusesTheReservedPrefix(t *testing.T) {
	claims := map[string]any{
		"acr": "gold", "auth_time": float64(time.Now().Add(-time.Minute).Unix()),
		"groups": []any{"devs", reservedPrefix + "tenant-a"},
	}
	real := realgen.New(t, reservedPrefix)
	gen := &stepUpGenerator{notAfter: time.Now().Add(time.Hour), real: real}
	rec := stepUpRequest(t, stepUpEnv(t, stepUpGold, claims), gen)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "ReservedGroupNotAllowed")
	assert.Zero(t, real.CSRs())
}
