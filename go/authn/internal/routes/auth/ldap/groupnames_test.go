package ldap

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func ldapGroups(cns ...string) []*goldap.Entry {
	var out []*goldap.Entry
	for _, cn := range cns {
		out = append(out, group("cn="+cn+",ou=groups,dc=corp", map[string][]string{"cn": {cn}}))
	}
	return out
}

// withPrefix is the LDAPConfig's spec.groupPrefix, spliced after groupSearch.
func withPrefix(prefix string) string { return `{},"groupPrefix":` + `"` + prefix + `"` }

// A directory group the installation reserves is refused at sign-in by the real
// generator: nothing minted or stored, one denied audit record. A name that
// resembles it passes. Every rule is the one the other sign-in methods have.
//
// okf-feature: reserved-group-names
func TestLoginRefusesAReservedGroupName(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cns      []string
		reserved []string
		fullPath bool
		code     int
	}{
		{"exact", []string{"devs", "viewers"}, []string{"viewers", "ops:"}, false, http.StatusForbidden},
		{"prefix", []string{"ops:team"}, []string{"viewers", "ops:"}, false, http.StatusForbidden},
		{"another letter case", []string{"Viewers", "OPS:team"}, []string{"viewers", "ops:"}, false, http.StatusOK},
		{"contains it", []string{"xviewers", "viewers-x"}, []string{"viewers", "ops:"}, false, http.StatusOK},
		{"kubeadm: from a directory", []string{"kubeadm:cluster-admins"}, nil, false, http.StatusForbidden},
		{"a bare name with requireFullPath", []string{"devs"}, nil, true, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			names, err := kubeconfig.NewGroupNames(tc.reserved, tc.fullPath)
			require.NoError(t, err)
			real := realgen.NewWith(t, names)
			got := loginAs(t, "corp", 200, 200, &fakeLDAP{entries: 1, groups: ldapGroups(tc.cns...)}, &fakeGenerator{real: real}, false, "alice", "")
			require.Equal(t, tc.code, got.code, got.body)
			if tc.code == http.StatusOK {
				return
			}
			assert.Equal(t, "GroupNameNotAllowed", got.cause)
			assert.False(t, got.tokened)
			assert.Zero(t, real.CSRs())
			assert.Empty(t, real.Stored())
			require.NotNil(t, got.record, "one audit record")
			assert.Equal(t, "denied", auditlogtest.String(*got.record, "krateo.audit.outcome"))
			assert.Equal(t, "reserved_group", auditlogtest.String(*got.record, "krateo.audit.denial_reason"))
		})
	}
}

// spec.groupPrefix goes in front of every name the search returns, before any
// check: the certificate's O, the token's groups and the audit record carry the
// prefixed name, and a prefixed name can't equal a reserved exact name.
//
// okf-feature: groups-in-credentials
func TestGroupPrefixReachesTheCredentialTheTokenAndTheRecord(t *testing.T) {
	names, err := kubeconfig.NewGroupNames([]string{"viewers", "ops:"}, true)
	require.NoError(t, err)
	real := realgen.NewWith(t, names)
	gen := &fakeGenerator{real: real}
	// "viewers" and "ops:team" are reserved, and requireFullPath is on: with the
	// prefix they are neither.
	got := loginAs(t, "corp", 200, 200, &fakeLDAP{entries: 1, groups: ldapGroups("viewers", "ops:team", "devs")}, gen, false, "alice", withPrefix("/ldap/"))
	require.Equal(t, http.StatusOK, got.code, got.body)
	want := []string{"/ldap/viewers", "/ldap/ops:team", "/ldap/devs"}
	assert.Subset(t, gen.info.GetGroups(), want)
	require.Len(t, real.CSRGroups(t), 1)
	assert.Subset(t, real.CSRGroups(t)[0], want, "the certificate's O")
	assert.NotContains(t, real.CSRGroups(t)[0], "devs")
	assert.NotContains(t, real.CSRGroups(t)[0], "viewers")

	var body struct {
		AccessToken string `json:"accessToken"`
	}
	require.NoError(t, json.Unmarshal([]byte(got.body), &body))
	claims := jwt.MapClaims{}
	_, _, err = jwt.NewParser().ParseUnverified(body.AccessToken, claims)
	require.NoError(t, err)
	var tokenGroups []string
	for _, g := range claims["groups"].([]any) {
		tokenGroups = append(tokenGroups, g.(string))
	}
	assert.Subset(t, tokenGroups, want, "the token's groups")
	assert.NotContains(t, tokenGroups, "viewers")

	require.NotNil(t, got.record)
	assert.Subset(t, auditlogtest.Strings(*got.record, "user.roles"), want, "the audit record's groups")

	// Without the prefix the same directory is refused: the names are reserved.
	bare := loginAs(t, "corp", 200, 200, &fakeLDAP{entries: 1, groups: ldapGroups("viewers")}, &fakeGenerator{real: realgen.NewWith(t, names)}, false, "alice", "")
	assert.Equal(t, http.StatusForbidden, bare.code)
	// Entries are verbatim: "ldap/ops:" never matches the prefixed name, and the
	// entry that spells the path reserves it.
	bareEntry, err := kubeconfig.NewGroupNames([]string{"ldap/ops:", "ops:"}, false)
	require.NoError(t, err)
	pass := loginAs(t, "corp", 200, 200, &fakeLDAP{entries: 1, groups: ldapGroups("ops:team")}, &fakeGenerator{real: realgen.NewWith(t, bareEntry)}, false, "alice", withPrefix("/ldap/"))
	assert.Equal(t, http.StatusOK, pass.code, "a prefixed name can't match a bare entry")
	listed, err := kubeconfig.NewGroupNames([]string{"/ldap/ops:"}, false)
	require.NoError(t, err)
	hit := loginAs(t, "corp", 200, 200, &fakeLDAP{entries: 1, groups: ldapGroups("ops:team")}, &fakeGenerator{real: realgen.NewWith(t, listed)}, false, "alice", withPrefix("/ldap/"))
	assert.Equal(t, http.StatusForbidden, hit.code, "a listed prefixed name is still refused")
}

// A prefix that breaks the CRD's pattern is refused at login (an apiserver that
// predates the pattern accepts it), never silently used.
func TestAnInvalidGroupPrefixFailsTheLogin(t *testing.T) {
	for _, prefix := range []string{"ldap/", "/ldap", "/", "//", "/a b/", "/" + strings.Repeat("a", 62) + "/"} {
		t.Run(prefix, func(t *testing.T) {
			got := loginAs(t, "corp", 200, 200, &fakeLDAP{entries: 1, groups: ldapGroups("devs")}, &fakeGenerator{}, false, "alice", withPrefix(prefix))
			assert.Equal(t, http.StatusInternalServerError, got.code, got.body)
			assert.Equal(t, "LDAPConfigInvalid", got.cause)
		})
	}
	ok := loginAs(t, "corp", 200, 200, &fakeLDAP{entries: 1, groups: ldapGroups("devs")}, &fakeGenerator{}, false, "alice", withPrefix("/corp/ldap.v2/"))
	assert.Equal(t, http.StatusOK, ok.code, ok.body)
}
