package oidc

import (
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Keycloak's group mapper with "full path" on sends "/admins" and "/team/dev":
// authn passes the claim through verbatim, into the certificate's groups and
// the token's, and allowedGroups matches exactly, so "/admins" admits and the
// bare "admins" does not (and the reverse).
func TestLoginPassesFullPathGroupsVerbatim(t *testing.T) {
	fullPath := map[string]any{"groups": []any{"/admins", "/team/dev"}}
	want := []string{"/admins", "/team/dev", userinfo.HumanGroup}

	gen := &stepUpGenerator{notAfter: time.Now().Add(time.Hour)}
	rec := loginRequest(t, oidcEnv(t, "", fullPath), gen)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Len(t, gen.sessions, 1)
	assert.Equal(t, want, gen.sessions[0].GetGroups(), "the certificate's groups")
	got := tokenGroups(t, rec.Body.Bytes())
	require.Len(t, got, len(want))
	for i, g := range want {
		assert.Equal(t, g, got[i], "the token's groups")
	}

	for name, tc := range map[string]struct {
		allowed string
		claims  map[string]any
		code    int
	}{
		"full path admits full path":          {`["/admins"]`, fullPath, http.StatusOK},
		"a nested full path admits":           {`["/team/dev"]`, fullPath, http.StatusOK},
		"bare name refuses full path":         {`["admins"]`, fullPath, http.StatusForbidden},
		"parent path refuses the nested one":  {`["/team"]`, fullPath, http.StatusForbidden},
		"bare nested name refuses":            {`["dev"]`, fullPath, http.StatusForbidden},
		"control: bare admits bare":           {`["admins"]`, map[string]any{"groups": []any{"admins"}}, http.StatusOK},
		"reverse: full path refuses bare":     {`["/admins"]`, map[string]any{"groups": []any{"admins"}}, http.StatusForbidden},
		"reverse: full path refuses the rest": {`["/admins"]`, map[string]any{"groups": []any{"admins", "team/dev"}}, http.StatusForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			gen := &stepUpGenerator{notAfter: time.Now().Add(time.Hour)}
			rec := loginRequest(t, oidcEnv(t, `"allowedGroups":`+tc.allowed, tc.claims), gen)
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			if tc.code == http.StatusForbidden {
				assert.Equal(t, "GroupNotAllowed", causeOf(t, rec))
				assert.Empty(t, gen.sessions, "nothing is minted for a refused user")
			}
		})
	}
}

// The reserved-prefix guards match by prefix, so a leading slash is not caught
// by them: "/krateo:pam:x" is not "krateo:pam:x". It grants nothing: RBAC
// compares a group name exactly, and no platform or Kubernetes group starts
// with "/". With the real generator, the login with the slash is issued and the
// one without is refused.
func TestLoginReservedPrefixesAreNotBypassedByALeadingSlash(t *testing.T) {
	const prefix = "krateo:incident-analysis:"
	for _, tc := range []struct {
		name    string
		groups  []any
		refused bool
	}{
		{"krateo:pam: bare", []any{"krateo:pam:x"}, true},
		{"krateo:pam: with a slash", []any{"/krateo:pam:x"}, false},
		{"delegation prefix bare", []any{prefix + "tenant-a"}, true},
		{"delegation prefix with a slash", []any{"/" + prefix + "tenant-a"}, false},
		{"platform group bare", []any{"krateo:services"}, true},
		{"platform group with a slash", []any{"/krateo:services"}, false},
		{"system group bare", []any{"system:masters"}, true},
		{"system group with a slash", []any{"/system:masters"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			real := realgen.New(t, prefix)
			rec, _ := loginRequestWith(t, oidcEnv(t, "", map[string]any{"groups": tc.groups}), real)
			if tc.refused {
				assert.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
				assert.Zero(t, real.CSRs())
				return
			}
			assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, 1, real.CSRs(), "issued, with the group verbatim")
			assert.Equal(t, tc.groups[0], tokenGroups(t, rec.Body.Bytes())[0])
		})
	}
}
