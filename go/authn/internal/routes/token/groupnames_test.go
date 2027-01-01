package token

import (
	"net/http"
	"testing"

	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An OAuth client is administrator-provisioned: it may carry kubeadm: and a bare
// name under requireFullPath, but never a name the list reserves.
//
// okf-feature: reserved-group-names
func TestTokenRefusesAReservedGroupName(t *testing.T) {
	for _, tc := range []struct {
		name     string
		groups   []string
		reserved []string
		fullPath bool
		code     int
	}{
		{"exact", []string{"ci", "viewers"}, []string{"viewers"}, false, http.StatusForbidden},
		{"exact with a slash, listed with it", []string{"/viewers"}, []string{"/viewers"}, false, http.StatusForbidden},
		{"a full-path group, a bare entry", []string{"/viewers"}, []string{"viewers"}, false, http.StatusOK},
		{"prefix", []string{"ops:team"}, []string{"ops:"}, false, http.StatusForbidden},
		{"another letter case", []string{"Viewers"}, []string{"viewers"}, false, http.StatusOK},
		{"contains it", []string{"xviewers"}, []string{"viewers"}, false, http.StatusOK},
		{"kubeadm: from a client", []string{"kubeadm:cluster-admins"}, nil, false, http.StatusOK},
		{"kubeadm: listed", []string{"kubeadm:cluster-admins"}, []string{"kubeadm:"}, false, http.StatusForbidden},
		{"a bare name with requireFullPath", []string{"ci"}, nil, true, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			audit, records := auditlogtest.New(t)
			r := newRigWith(t, func(o *Options) { o.Audit = audit }, func(c *Client) { c.Groups = tc.groups })
			names, err := kubeconfig.NewGroupNames(tc.reserved, tc.fullPath)
			require.NoError(t, err)
			real := realgen.NewWith(t, names)
			r.gen.real = real
			rec := r.post(grant(), basicHeader("ci-pipeline", goodSecret))
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			if tc.code == http.StatusOK {
				assert.Equal(t, 1, real.CSRs())
				return
			}
			assert.NotContains(t, rec.Body.String(), "access_token")
			assert.Zero(t, real.CSRs())
			assert.Empty(t, real.Stored())
			// The rig's request has no audit middleware, so the record's shape isn't
			// asserted (auditlog's own tests do); that it is written once, denied
			// and with this reason, is.
			require.Len(t, records.Records(), 1, "one audit record")
			rc := records.Records()[0]
			assert.Equal(t, auditlog.LoginAction(storage.StrategyServiceAccount), auditlogtest.String(rc, "krateo.action"))
			assert.Equal(t, "denied", auditlogtest.String(rc, "krateo.audit.outcome"))
			assert.Equal(t, "reserved_group", auditlogtest.String(rc, "krateo.audit.denial_reason"))
		})
	}
}
