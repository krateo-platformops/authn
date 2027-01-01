package delegate

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tokenOfAccount is alice's authn token that says which account signed in.
func tokenOfAccount(t *testing.T, k keys) string {
	t.Helper()
	tok, err := jwtutil.CreateToken(jwtutil.CreateTokenOptions{Username: "alice", Groups: []string{"devs", userinfo.HumanGroup},
		Duration: time.Hour, KeyID: "current", PrivateKey: k.current, Principal: jwtutil.PrincipalHuman,
		AccountHash: jwtutil.NewAccountHash("https://idp.example", "1")})
	require.NoError(t, err)
	require.Contains(t, claimNames(t, tok), "account_hash")
	return tok
}

func claimNames(t *testing.T, tok string) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(tok, claims)
	require.NoError(t, err)
	return claims
}

// No delegated token says which account signed in, even when the token it was
// issued for does.
func TestADelegatedTokenDoesNotSayWhichAccount(t *testing.T) {
	k, kc := newKeys(t), newRealm(t)
	check := func(t *testing.T, h http.Handler, f url.Values) {
		t.Helper()
		out, _ := issued(t, k, exchange(h, "projected-sa-token", f))
		assert.NotContains(t, claimNames(t, out.AccessToken), "account_hash")
	}
	for name, audience := range map[string]string{"no audience": "", "an audience": "tools.krateo-system", "token only": "events.krateo-system"} {
		t.Run(name, func(t *testing.T) {
			rc, _ := apiserver(t, mapping(tokenOnly))
			h, _ := k.withGenerator(t, rc, everyoneSignedIn{}, &fakeGenerator{})
			check(t, h, formFor(tokenOfAccount(t, k), audience))
		})
	}
	t.Run("an identity provider's token", func(t *testing.T) {
		rc := idpAPIServer(t, kc, idpDelegation, []string{"tenants"})
		h, _ := k.idpRoute(t, rc, secrets{"alice": claimed(kc.claimOf("uid-alice"))})
		check(t, h, idpForm(kc.accessToken(t, kc.key, jwt.SigningMethodRS256, map[string]any{
			"account_hash": string(jwtutil.NewAccountHash(kc.issuer, "uid-alice"))})))
	})
	t.Run("a namespace-scoped one", func(t *testing.T) {
		rc, _ := apiserver(t, mapping(""))
		h, _ := k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), &fakeGenerator{})
		check(t, h, scopedForm("incident-analysis", "tenant-a"))
	})
}
