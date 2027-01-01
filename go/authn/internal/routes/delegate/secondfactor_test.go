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

const (
	realmSpec = `"clientID":"krateo-portal","redirectURI":"https://cmp.example/auth","allowedGroups":["tenants","/admins","/admins/ops","/devs"]`
	// A realm's amr values, as the OIDCConfig maps them.
	secondFactorSpec = `"secondFactor":{"methods":[{"value":"pwd","method":"password"},{"value":"otp","method":"otp"},{"value":"pop","method":"security_key"}]}`
)

func requiringSecondFactor(t *testing.T, groups ...string) kubeconfig.GroupNames {
	t.Helper()
	n, err := kubeconfig.GroupNames{}.WithSecondFactor(groups)
	require.NoError(t, err)
	return n
}

// An identity provider's access token on /delegate (authn#255) is checked like
// a sign-in: for a listed group, the validated token's claim must hold a value
// the OIDCConfig maps to a second factor. The refusal says the agent has to be
// connected again, the record says insufficient_assurance, and nothing is
// minted or asked of the generator.
//
// okf-feature: second-factor
func TestDelegationOfAnIdentityProvidersTokenNeedsASecondFactor(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, tc := range []struct {
		name   string
		spec   string // the OIDCConfig's extra spec
		groups []any
		amr    any
		code   int
		cause  string
	}{
		{"a one-time code", secondFactorSpec, []any{"/admins"}, []any{"pwd", "otp"}, http.StatusOK, ""},
		{"a security key", secondFactorSpec, []any{"/admins"}, []any{"pwd", "pop"}, http.StatusOK, ""},
		{"the password only", secondFactorSpec, []any{"/admins"}, []any{"pwd"}, http.StatusForbidden, "SecondFactorRequired"},
		{"no claim", secondFactorSpec, []any{"/admins"}, nil, http.StatusForbidden, "SecondFactorRequired"},
		{"one string", secondFactorSpec, []any{"/admins"}, "otp", http.StatusForbidden, "SecondFactorRequired"},
		{"a group below the entry", secondFactorSpec, []any{"/admins/ops"}, []any{"pwd"}, http.StatusForbidden, "SecondFactorRequired"},
		{"an unlisted person", secondFactorSpec, []any{"/devs"}, []any{"pwd"}, http.StatusOK, ""},
		{"an OIDCConfig that can't prove one", "", []any{"/admins"}, []any{"pwd", "otp"}, http.StatusForbidden, "SignInMethodNotAllowed"},
		{"an OIDCConfig that can't prove one, an unlisted person", "", []any{"/devs"}, []any{"pwd"}, http.StatusOK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k, kc := newKeys(t), newRealm(t)
			spec := `{"discoveryURL":"` + kc.issuer + `/.well-known/openid-configuration",` + realmSpec
			if tc.spec != "" {
				spec += "," + tc.spec
			}
			rc := idpAPIServerWith(t, idpDelegation, map[string]string{"keycloak": spec + "}"})
			names := requiringSecondFactor(t, "/admins")
			real := realgen.NewWith(t, names)
			rec, records := auditlogtest.New(t)
			h := auditlog.Middleware(Route(rc, Options{
				PrivateKey: k.current, KeyID: "current",
				Audit: rec, Lookup: secrets{"alice": claimed(kc.claimOf("uid-alice"))}, Generator: real, GroupNames: names,
			}).Handler())

			claims := map[string]any{"groups": tc.groups}
			if tc.amr != nil {
				claims["amr"] = tc.amr
			}
			resp := exchange(h, "sa", idpForm(kc.accessToken(t, kc.key, jwt.SigningMethodRS256, claims), "agentiko"))
			require.Equal(t, tc.code, resp.Code, resp.Body.String())
			if tc.code == http.StatusOK {
				return
			}
			assert.Equal(t, tc.cause, cause(t, resp))
			assert.NotContains(t, resp.Body.String(), "access_token")
			assert.NotContains(t, resp.Body.String(), "admins", "the answer names no group")
			if tc.cause == "SecondFactorRequired" {
				assert.Contains(t, resp.Body.String(), "connected again", "an offline token doesn't pick up a new proof")
			}
			assert.Zero(t, real.CSRs())
			assert.Empty(t, real.Stored())
			r := auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate)
			assert.Equal(t, audit.OutcomeDenied, auditlogtest.String(r, "krateo.audit.outcome"))
			assert.Equal(t, "insufficient_assurance", auditlogtest.String(r, audit.KeyDenialReason), "sign_in_method_not_allowed is a sign-in's reason")
			for _, rc := range records.Records() {
				assert.NotEqual(t, auditlog.ActionDelegateCredential, auditlogtest.String(rc, "krateo.action"), "refused before any credential was asked for")
			}
		})
	}
}

// authn's own token on /delegate carries no proof and is not checked again:
// the check happened when its session was issued.
func TestDelegationOfAnAuthnTokenIsNotCheckedForASecondFactorAgain(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	names := requiringSecondFactor(t, "/admins")
	real := realgen.NewWith(t, names)
	rec, _ := auditlogtest.New(t)
	h := auditlog.Middleware(Route(rc, Options{
		PrivateKey: k.current, KeyID: "current",
		PreviousKeys: []jwks.Key{{KID: "previous", Pub: &k.previous.PublicKey}},
		Audit:        rec, Lookup: everyoneSignedIn{}, Generator: real, GroupNames: names,
	}).Handler())

	groups := []string{"/admins", "krateo:principal:human"}
	resp := exchange(h, "projected-sa-token", form(mint(t, "alice", groups, k.current, "current", time.Hour, nil, "human")))
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
	assert.Equal(t, 1, real.CSRs())
}
