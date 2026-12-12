package ldap

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An LDAP sign-in is a person's: its session credential carries the marker
// in the certificate's groups and in the token's, once, and a directory group
// named like it is dropped, never granted.
func TestLoginMarksThePersonHuman(t *testing.T) {
	for _, tc := range []struct {
		name   string
		groups []*ldap.Entry
		want   []string
	}{
		{"no groups", []*ldap.Entry{}, []string{userinfo.HumanGroup}},
		{"plain", []*ldap.Entry{group("cn=devs,ou=groups,dc=corp", map[string][]string{"cn": {"devs"}})},
			[]string{"devs", userinfo.HumanGroup}},
		{"the directory asserts the marker", []*ldap.Entry{
			group("cn=devs,ou=groups,dc=corp", map[string][]string{"cn": {"devs"}}),
			group("cn=h,ou=groups,dc=corp", map[string][]string{"cn": {userinfo.HumanGroup}}),
		}, []string{"devs", userinfo.HumanGroup}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srvLDAP := &fakeLDAP{entries: 1, groups: tc.groups}
			gen := &fakeGenerator{}
			got := loginAs(t, "corp", 200, 200, srvLDAP, gen, false, "alice", "")
			require.Equal(t, http.StatusOK, got.code, got.body)

			assert.Equal(t, tc.want, gen.info.GetGroups(), "the certificate's groups")

			var out struct {
				AccessToken string `json:"accessToken"`
			}
			require.NoError(t, json.Unmarshal([]byte(got.body), &out))
			claims := jwt.MapClaims{}
			_, _, err := jwt.NewParser().ParseUnverified(out.AccessToken, claims)
			require.NoError(t, err)
			want := make([]any, 0, len(tc.want))
			for _, g := range tc.want {
				want = append(want, g)
			}
			assert.Equal(t, want, claims["groups"], "the token's groups are the certificate's")
		})
	}
}
