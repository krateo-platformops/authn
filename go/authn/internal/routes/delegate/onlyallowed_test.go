package delegate

import (
	"net/http"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// spec.onlyAllowedGroups on /delegate with an identity provider's access
// token (realmSpec admits tenants, /admins, /admins/ops and /devs): the
// identity gets only the admitted groups, the delegated mark is added after,
// and a left-out group isn't judged by the second-factor list.
//
// okf-feature: allowed-groups
func TestDelegationOfAnIdentityProvidersTokenIssuesOnlyTheAdmittedGroups(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, tc := range []struct {
		name   string
		extra  string
		names  kubeconfig.GroupNames
		claims map[string]any
		code   int
		want   []string // the certificate's O, nil: none issued
		cause  string
	}{
		{"one of two admitted", `"onlyAllowedGroups":true`, kubeconfig.GroupNames{}, map[string]any{"groups": []any{"/devs", "/other"}},
			http.StatusOK, []string{"/devs", userinfo.DelegatedGroup}, ""},
		{"the field is off", `"onlyAllowedGroups":false`, kubeconfig.GroupNames{}, map[string]any{"groups": []any{"/devs", "/other"}},
			http.StatusOK, []string{"/devs", "/other", userinfo.DelegatedGroup}, ""},
		{"the field is absent: as ever", ``, kubeconfig.GroupNames{}, map[string]any{"groups": []any{"/devs", "/other"}},
			http.StatusOK, []string{"/devs", "/other", userinfo.DelegatedGroup}, ""},
		{"a path is not its bare name", `"onlyAllowedGroups":true`, kubeconfig.GroupNames{}, map[string]any{"groups": []any{"devs", "/devs2", "/admins/x"}},
			http.StatusForbidden, nil, "GroupNotAllowed"},
		{"a left-out group of the second-factor list", `"onlyAllowedGroups":true`, requiringSecondFactor(t, "/staff"),
			map[string]any{"groups": []any{"/devs", "/staff"}}, http.StatusOK, []string{"/devs", userinfo.DelegatedGroup}, ""},
		{"the same list, the field off", ``, requiringSecondFactor(t, "/devs"),
			map[string]any{"groups": []any{"/devs"}}, http.StatusForbidden, nil, "SignInMethodNotAllowed"},
		{"an issued group of the list is judged", `"onlyAllowedGroups":true,` + secondFactorSpec, requiringSecondFactor(t, "/devs"),
			map[string]any{"groups": []any{"/devs", "/other"}, "amr": []any{"pwd"}}, http.StatusForbidden, nil, "SecondFactorRequired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(util.NamespaceEnvVar, "krateo-system")
			k, kc := newKeys(t), newRealm(t)
			spec := `{"discoveryURL":"` + kc.issuer + `/.well-known/openid-configuration",` + realmSpec
			if tc.extra != "" {
				spec += "," + tc.extra
			}
			rc := idpAPIServerWith(t, idpDelegation, map[string]string{"keycloak": spec + "}"})
			real := realgen.NewWith(t, tc.names)
			rec, _ := auditlogtest.New(t)
			h := auditlog.Middleware(Route(rc, Options{
				PrivateKey: k.current, KeyID: "current",
				Audit: rec, Lookup: secrets{"alice": claimed(kc.claimOf("uid-alice"))}, Generator: real, GroupNames: tc.names,
			}).Handler())
			resp := exchange(h, "sa", idpForm(kc.accessToken(t, kc.key, jwt.SigningMethodRS256, tc.claims), "agentiko"))
			require.Equal(t, tc.code, resp.Code, resp.Body.String())
			if tc.code != http.StatusOK {
				assert.Equal(t, tc.cause, cause(t, resp))
				assert.Zero(t, real.CSRs())
				return
			}
			require.Equal(t, 1, real.CSRs())
			assert.ElementsMatch(t, tc.want, real.CSRGroups(t)[0])
		})
	}
}

// An object that bypassed the schema, with onlyAllowedGroups and no
// allowedGroups, is authn's failure: nothing is issued.
func TestDelegationRefusesOnlyAllowedGroupsWithoutAllowedGroups(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	k, kc := newKeys(t), newRealm(t)
	spec := `{"discoveryURL":"` + kc.issuer + `/.well-known/openid-configuration","clientID":"krateo-portal","redirectURI":"https://cmp.example/auth","onlyAllowedGroups":true}`
	rc := idpAPIServerWith(t, idpDelegation, map[string]string{"keycloak": spec})
	real := realgen.New(t)
	rec, _ := auditlogtest.New(t)
	h := auditlog.Middleware(Route(rc, Options{
		PrivateKey: k.current, KeyID: "current",
		Audit: rec, Lookup: secrets{"alice": claimed(kc.claimOf("uid-alice"))}, Generator: real,
	}).Handler())
	resp := exchange(h, "sa", idpForm(kc.accessToken(t, kc.key, jwt.SigningMethodRS256, map[string]any{"groups": []any{"/devs"}}), "agentiko"))
	assert.GreaterOrEqual(t, resp.Code, http.StatusInternalServerError, resp.Body.String())
	assert.Zero(t, real.CSRs())
}
