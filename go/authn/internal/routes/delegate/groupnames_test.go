package delegate

import (
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/routes/jwks"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var delegatedGroupCases = []struct {
	name     string
	groups   []string
	reserved []string
	fullPath bool
	code     int
}{
	{"exact", []string{"viewers"}, []string{"viewers", "ops:"}, false, http.StatusForbidden},
	{"exact with a slash, listed with it", []string{"/viewers"}, []string{"/viewers"}, false, http.StatusForbidden},
	{"a full-path group, a bare entry", []string{"/viewers"}, []string{"viewers"}, false, http.StatusOK},
	{"prefix", []string{"ops:team"}, []string{"ops:"}, false, http.StatusForbidden},
	{"another letter case", []string{"Viewers"}, []string{"viewers"}, false, http.StatusOK},
	{"contains it", []string{"xviewers"}, []string{"viewers"}, false, http.StatusOK},
	{"kubeadm:", []string{"kubeadm:cluster-admins"}, nil, false, http.StatusForbidden},
	{"a bare name with requireFullPath", []string{"devs"}, nil, true, http.StatusForbidden},
	{"a full path with requireFullPath", []string{"/devs"}, nil, true, http.StatusOK},
}

// An exchange of authn's own token is refused when the person's groups carry a
// name the installation reserves, whatever it was when the token was issued:
// no credential minted or stored, no token answered, one denied record for the
// exchange and one for the credential. The markers the token carries (the
// human marker, the step-up group) are exempt and stripped.
func TestDelegationOfAnAuthnTokenRefusesAReservedGroupName(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, tc := range delegatedGroupCases {
		t.Run(tc.name, func(t *testing.T) {
			k := newKeys(t)
			rc, _ := apiserver(t, mapping(`{"allowed":true}`))
			names, err := kubeconfig.NewGroupNames(tc.reserved, tc.fullPath)
			require.NoError(t, err)
			real := realgen.NewWith(t, names)
			rec, records := auditlogtest.New(t)
			h := auditlog.Middleware(Route(rc, Options{
				PrivateKey: k.current, KeyID: "current",
				PreviousKeys: []jwks.Key{{KID: "previous", Pub: &k.previous.PublicKey}},
				Audit:        rec, Lookup: everyoneSignedIn{}, Generator: real, GroupNames: names,
			}).Handler())

			groups := append(append([]string{}, tc.groups...), "krateo:principal:human", "krateo:loa:2")
			resp := exchange(h, "projected-sa-token", form(mint(t, "alice", groups, k.current, "current", time.Hour, nil, "human")))
			require.Equal(t, tc.code, resp.Code, resp.Body.String())
			if tc.code == http.StatusOK {
				assert.Equal(t, 1, real.CSRs())
				return
			}
			assert.Equal(t, "GroupNameNotAllowed", cause(t, resp))
			assert.NotContains(t, resp.Body.String(), "access_token")
			assert.Zero(t, real.CSRs())
			assert.Empty(t, real.Stored())
			for _, action := range []string{auditlog.ActionDelegate, auditlog.ActionDelegateCredential} {
				r := auditlogtest.OnlyAction(t, records, action)
				assert.Equal(t, audit.OutcomeDenied, auditlogtest.String(r, "krateo.audit.outcome"), action)
				assert.Equal(t, "reserved_group", auditlogtest.String(r, audit.KeyDenialReason), action)
			}
		})
	}
}

// An exchange of an identity provider's token is refused the same way, by the
// check that vouches for the person before any credential is asked for.
func TestDelegationOfAnIdentityProvidersTokenRefusesAReservedGroupName(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, tc := range delegatedGroupCases {
		t.Run(tc.name, func(t *testing.T) {
			k, kc := newKeys(t), newRealm(t)
			rc := idpAPIServer(t, kc, idpDelegation, append(append([]string{}, tc.groups...), "tenants"))
			names, err := kubeconfig.NewGroupNames(tc.reserved, tc.fullPath)
			require.NoError(t, err)
			real := realgen.NewWith(t, names)
			rec, records := auditlogtest.New(t)
			h := auditlog.Middleware(Route(rc, Options{
				PrivateKey: k.current, KeyID: "current",
				Audit: rec, Lookup: secrets{"alice": claimed(kc.claimOf("uid-alice"))}, Generator: real, GroupNames: names,
			}).Handler())

			groups := make([]any, len(tc.groups))
			for i, g := range tc.groups {
				groups[i] = g
			}
			resp := exchange(h, "sa", idpForm(kc.accessToken(t, kc.key, jwt.SigningMethodRS256, map[string]any{"groups": groups}), "agentiko"))
			require.Equal(t, tc.code, resp.Code, resp.Body.String())
			if tc.code == http.StatusOK {
				return
			}
			assert.Equal(t, "GroupNameNotAllowed", cause(t, resp))
			assert.NotContains(t, resp.Body.String(), "access_token")
			assert.Zero(t, real.CSRs())
			assert.Empty(t, real.Stored())
			r := auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate)
			assert.Equal(t, audit.OutcomeDenied, auditlogtest.String(r, "krateo.audit.outcome"))
			assert.Equal(t, "reserved_group", auditlogtest.String(r, audit.KeyDenialReason))
			// Refused by the vouching check, before any credential was asked for.
			for _, rc := range records.Records() {
				assert.NotEqual(t, auditlog.ActionDelegateCredential, auditlogtest.String(rc, "krateo.action"))
			}
		})
	}
}
