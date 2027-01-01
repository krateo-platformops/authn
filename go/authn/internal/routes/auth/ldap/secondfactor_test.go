package ldap

import (
	"net/http"
	"testing"

	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A listed group (or one below it) is refused at sign-in by the real generator
// with SignInMethodNotAllowed: this method can't prove a second factor. Nothing
// is minted, stored or answered, and one denied record says
// sign_in_method_not_allowed. A longer name, another form of the name, and an
// installation with no list are signed in as ever.
//
// okf-feature: second-factor
func TestLoginRefusesAListedGroupWithoutASecondFactor(t *testing.T) {
	for _, tc := range []struct {
		name     string
		cns      []string
		reserved []string
		fullPath bool
		code     int
	}{
		{"listed", []string{"devs", "admins"}, []string{"admins"}, false, http.StatusForbidden},
		{"below the entry", []string{"admins/ops"}, []string{"admins"}, false, http.StatusForbidden},
		{"a longer name", []string{"admins2"}, []string{"admins"}, false, http.StatusOK},
		{"a full-path group, a bare entry", []string{"/admins"}, []string{"admins"}, false, http.StatusOK},
		{"no list", []string{"admins"}, nil, false, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			names, err := kubeconfig.GroupNames{}.WithSecondFactor(tc.reserved)
			require.NoError(t, err)
			real := realgen.NewWith(t, names)
			got := loginAs(t, "corp", 200, 200, &fakeLDAP{entries: 1, groups: ldapGroups(tc.cns...)}, &fakeGenerator{real: real}, false, "alice", "")
			require.Equal(t, tc.code, got.code, got.body)
			if tc.code == http.StatusOK {
				return
			}
			assert.Equal(t, "SignInMethodNotAllowed", got.cause)
			assert.False(t, got.tokened)
			assert.Zero(t, real.CSRs())
			assert.Empty(t, real.Stored())
			require.NotNil(t, got.record, "one audit record")
			assert.Equal(t, "denied", auditlogtest.String(*got.record, "krateo.audit.outcome"))
			assert.Equal(t, "sign_in_method_not_allowed", auditlogtest.String(*got.record, "krateo.audit.denial_reason"))
		})
	}
}
