package oidc

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tokenGroups(t *testing.T, body []byte) []any {
	t.Helper()
	var out struct {
		AccessToken string `json:"accessToken"`
	}
	require.NoError(t, json.Unmarshal(body, &out))
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(out.AccessToken, claims)
	require.NoError(t, err)
	groups, _ := claims["groups"].([]any)
	return groups
}

// An OIDC sign-in is a person's: its session credential carries the marker in
// the certificate's groups and in the token's, once, whether or not the IdP's
// groups claim asserts it. The IdP's krateo:loa: copy is dropped as before.
//
// okf-feature: groups-in-credentials
func TestLoginMarksThePersonHuman(t *testing.T) {
	for _, tc := range []struct {
		name   string
		claims map[string]any
		want   []string
	}{
		{"plain", map[string]any{"groups": []any{"devs"}}, []string{"devs", userinfo.HumanGroup}},
		{"the IdP asserts the marker", map[string]any{"groups": []any{"devs", userinfo.HumanGroup, "krateo:loa:2"}}, []string{"devs", userinfo.HumanGroup}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gen := &stepUpGenerator{notAfter: time.Now().Add(time.Hour)}
			rec := loginRequest(t, oidcEnv(t, "", tc.claims), gen)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			require.Len(t, gen.sessions, 1)

			assert.Equal(t, tc.want, gen.sessions[0].GetGroups(), "the certificate's groups")
			want := make([]any, 0, len(tc.want))
			for _, g := range tc.want {
				want = append(want, g)
			}
			assert.Equal(t, want, tokenGroups(t, rec.Body.Bytes()), "the token's groups are the certificate's")
		})
	}
}

// A step-up carries the marker and the level, once each, when the IdP asserts
// either: authn grants them, the source never does.
func TestStepUpMarksThePersonHuman(t *testing.T) {
	claims := map[string]any{
		"acr": "gold", "auth_time": float64(time.Now().Add(-time.Minute).Unix()),
		"groups": []any{"devs", userinfo.HumanGroup, "krateo:loa:2"},
	}
	rc := stepUpEnv(t, stepUpGold, claims)
	gen := &stepUpGenerator{notAfter: time.Now().Add(time.Hour)}
	rec := stepUpRequest(t, rc, gen)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Len(t, gen.stepUps, 1)
	assert.Equal(t, []string{"devs", userinfo.HumanGroup, "krateo:loa:2"}, gen.stepUps[0].GetGroups())
	assert.Equal(t, []any{"devs", userinfo.HumanGroup, "krateo:loa:2"}, tokenGroups(t, rec.Body.Bytes()))
}
