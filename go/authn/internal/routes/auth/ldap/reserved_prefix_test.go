package ldap

import (
	"net/http"
	"testing"

	goldap "github.com/go-ldap/ldap/v3"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A directory group under a delegation prefix is refused at sign-in by the
// real generator, nothing minted; an ordinary one signs in (the control).
func TestLoginRefusesTheReservedPrefix(t *testing.T) {
	for _, tc := range []struct {
		cn   string
		code int
	}{
		{"krateo:incident-analysis:tenant-a", http.StatusForbidden},
		{"devs", http.StatusOK},
		{"krateo:pam:ops", http.StatusForbidden}, // built-in reserved prefix
	} {
		real := realgen.New(t, "krateo:incident-analysis:")
		srvLDAP := &fakeLDAP{entries: 1, groups: []*goldap.Entry{group("cn=g,ou=groups,dc=corp", map[string][]string{"cn": {tc.cn}})}}
		got := loginAs(t, "corp", 200, 200, srvLDAP, &fakeGenerator{real: real}, false, "alice", "")
		require.Equal(t, tc.code, got.code, got.body)
		if tc.code == http.StatusForbidden {
			assert.Contains(t, got.body, "ReservedGroupNotAllowed")
			assert.Zero(t, real.CSRs())
		}
	}
}
