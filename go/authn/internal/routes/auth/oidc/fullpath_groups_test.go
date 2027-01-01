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
//
// okf-feature: groups-in-credentials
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

// The reserved-prefix guards match a group with its one leading slash trimmed,
// so the full-path form of a reserved or platform group is refused as its bare
// form is, with the real generator and no credential minted. A migration to
// full paths rewrites every binding naming a group to "/...": without this, a
// binding to "/krateo:pam:x" would be matched by an IdP group of that name.
// Controls: "/admins" and a nested path holding the word are issued.
func TestLoginReservedPrefixesAreRefusedWithALeadingSlash(t *testing.T) {
	const prefix = "krateo:incident-analysis:"
	for _, tc := range []struct {
		name   string
		groups []any
		cause  string // "" = issued
	}{
		{"krateo:pam: bare", []any{"krateo:pam:x"}, "ReservedGroupNotAllowed"},
		{"krateo:pam: with a slash", []any{"/krateo:pam:x"}, "ReservedGroupNotAllowed"},
		{"delegation prefix bare", []any{prefix + "tenant-a"}, "ReservedGroupNotAllowed"},
		{"delegation prefix with a slash", []any{"/" + prefix + "tenant-a"}, "ReservedGroupNotAllowed"},
		{"platform group bare", []any{"krateo:services"}, "PlatformGroupNotAllowed"},
		{"platform group with a slash", []any{"/krateo:services"}, "PlatformGroupNotAllowed"},
		{"system group bare", []any{"system:masters"}, "SystemGroupNotAllowed"},
		{"system group with a slash", []any{"/system:masters"}, "SystemGroupNotAllowed"},
		{"control: full-path groups", []any{"/admins", "/team/dev"}, ""},
		{"control: a nested path holding the word", []any{"/team/krateo:pam:x"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			real := realgen.New(t, prefix)
			rec, _ := loginRequestWith(t, oidcEnv(t, "", map[string]any{"groups": tc.groups}), real)
			if tc.cause != "" {
				require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
				assert.Equal(t, tc.cause, causeOf(t, rec))
				assert.Zero(t, real.CSRs(), "no credential was minted")
				return
			}
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.Equal(t, 1, real.CSRs(), "issued, with the groups verbatim")
			assert.Equal(t, tc.groups[0], tokenGroups(t, rec.Body.Bytes())[0])
		})
	}
}
