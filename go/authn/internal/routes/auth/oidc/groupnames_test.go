package oidc

import (
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var groupNameCases = []struct {
	name     string
	groups   []any
	reserved []string
	fullPath bool
	code     int
}{
	{"exact", []any{"devs", "viewers"}, []string{"viewers", "ops:"}, false, http.StatusForbidden},
	{"exact with a slash, listed with it", []any{"/viewers"}, []string{"/viewers"}, false, http.StatusForbidden},
	{"a full-path group, a bare entry", []any{"/viewers"}, []string{"viewers"}, false, http.StatusOK},
	{"prefix", []any{"ops:team"}, []string{"ops:"}, false, http.StatusForbidden},
	{"prefix with a slash, listed with it", []any{"/ops:team"}, []string{"/ops:"}, false, http.StatusForbidden},
	{"a full-path group, a bare prefix", []any{"/ops:team"}, []string{"ops:"}, false, http.StatusOK},
	{"another letter case", []any{"Viewers", "OPS:x"}, []string{"viewers", "ops:"}, false, http.StatusOK},
	{"contains it", []any{"xviewers", "/t/ops:x"}, []string{"viewers", "ops:"}, false, http.StatusOK},
	{"kubeadm:", []any{"kubeadm:cluster-admins"}, nil, false, http.StatusForbidden},
	{"a bare name with requireFullPath", []any{"devs"}, nil, true, http.StatusForbidden},
	{"a full path with requireFullPath", []any{"/devs", "/team/sre"}, nil, true, http.StatusOK},
}

// The IdP's groups claim is checked by the real generator: refused with
// nothing minted, stored or answered, and one denied record. The authn marker an
// IdP tries to assert (krateo:loa:2, dropped) never counts as a bare name.
//
// okf-feature: reserved-group-names
func TestLoginRefusesAReservedGroupName(t *testing.T) {
	for _, tc := range groupNameCases {
		t.Run(tc.name, func(t *testing.T) {
			names, err := kubeconfig.NewGroupNames(tc.reserved, tc.fullPath)
			require.NoError(t, err)
			real := realgen.NewWith(t, names)
			rec, records := loginRequestWith(t, oidcEnv(t, "", map[string]any{"groups": append(tc.groups, "krateo:loa:2")}), real)
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			if tc.code == http.StatusOK {
				assert.Equal(t, 1, real.CSRs())
				return
			}
			assert.Contains(t, rec.Body.String(), "GroupNameNotAllowed")
			assert.NotContains(t, rec.Body.String(), "accessToken")
			assert.Zero(t, real.CSRs())
			assert.Empty(t, real.Stored())
			auditlogtest.OnlyDenied(t, records, "authn.login.oidc", "reserved_group")
		})
	}
}

// The step-up carries the same rules.
//
// okf-feature: reserved-group-names
func TestStepUpRefusesAReservedGroupName(t *testing.T) {
	for _, tc := range groupNameCases {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]any{
				"acr": "gold", "auth_time": float64(time.Now().Add(-time.Minute).Unix()),
				"groups": append(tc.groups, "krateo:loa:2"),
			}
			names, err := kubeconfig.NewGroupNames(tc.reserved, tc.fullPath)
			require.NoError(t, err)
			real := realgen.NewWith(t, names)
			gen := &stepUpGenerator{notAfter: time.Now().Add(time.Hour), real: real}
			rec := stepUpRequest(t, stepUpEnv(t, stepUpGold, claims), gen)
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			if tc.code == http.StatusOK {
				assert.Equal(t, 1, real.CSRs())
				return
			}
			assert.Contains(t, rec.Body.String(), "GroupNameNotAllowed")
			assert.Zero(t, real.CSRs())
			assert.Empty(t, real.Stored())
			auditlogtest.OnlyDenied(t, gen.records, "authn.stepup.oidc", "reserved_group")
		})
	}
}
