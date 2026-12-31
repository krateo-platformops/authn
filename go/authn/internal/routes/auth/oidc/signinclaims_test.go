package oidc

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tokenClaims(t *testing.T, body []byte) jwt.MapClaims {
	t.Helper()
	var out struct {
		AccessToken string `json:"accessToken"`
	}
	require.NoError(t, json.Unmarshal(body, &out))
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(out.AccessToken, claims)
	require.NoError(t, err)
	return claims
}

// A sign-in's token states how and when the person signed in as far as the
// provider's ID token says it, and nothing otherwise. A provider's clock that
// runs ahead costs the claim, never the sign-in.
func TestLoginTokenStatesHowAndWhen(t *testing.T) {
	ago := func(d time.Duration) float64 { return float64(time.Now().Add(-d).Unix()) }
	for _, tc := range []struct {
		name    string
		spec    string
		claims  map[string]any
		at      bool
		methods []any
	}{
		{"password and code", keycloakSecondFactor, map[string]any{"amr": []any{"pwd", "otp"}, "auth_time": ago(time.Minute)}, true, []any{"password", "otp"}},
		{"password only", keycloakSecondFactor, map[string]any{"amr": []any{"pwd"}, "auth_time": ago(time.Minute)}, true, []any{"password"}},
		{"no methods in the ID token", keycloakSecondFactor, map[string]any{"auth_time": ago(time.Minute)}, true, nil},
		{"only methods the OIDCConfig doesn't list", keycloakSecondFactor, map[string]any{"amr": []any{"canary-method"}}, false, nil},
		{"an OIDCConfig that reads no methods", "", map[string]any{"amr": []any{"pwd", "otp"}, "auth_time": ago(time.Minute)}, true, nil},
		{"nothing said", "", map[string]any{}, false, nil},
		{"the provider's clock a minute ahead", "", map[string]any{"auth_time": ago(-time.Minute)}, false, nil},
		{"auth_time 0", "", map[string]any{"auth_time": float64(0)}, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gen := &stepUpGenerator{notAfter: time.Now().Add(time.Hour)}
			rec := loginRequest(t, oidcEnv(t, tc.spec, tc.claims), gen)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			c := tokenClaims(t, rec.Body.Bytes())
			if tc.at {
				assert.Equal(t, tc.claims["auth_time"], c["auth_time"], "the ID token's, as given")
			} else {
				assert.NotContains(t, c, "auth_time")
			}
			if tc.methods != nil {
				assert.Equal(t, tc.methods, c["authentication_methods"])
			} else {
				assert.NotContains(t, c, "authentication_methods")
			}
			assert.NotContains(t, c["groups"], "krateo:loa:2", "a sign-in is never a step-up")
		})
	}
}

// A step-up's token states the methods too; one that proved none and is only
// recorded states none, so krateo:loa:2 alone is not read as a second factor.
func TestStepUpTokenStatesTheMethods(t *testing.T) {
	const records = `"stepUp":{"acrValues":["gold"]},"secondFactor":{"stepUp":"Record","methods":[{"value":"pwd","method":"password"},{"value":"otp","method":"otp"}]}`
	for name, tc := range map[string]struct {
		amr  any
		want any
	}{
		"with the code":    {[]any{"pwd", "otp"}, []any{"password", "otp"}},
		"without the code": {[]any{"pwd"}, []any{"password"}},
		"nothing said":     {nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			claims := map[string]any{"acr": "gold", "auth_time": float64(time.Now().Add(-time.Minute).Unix())}
			if tc.amr != nil {
				claims["amr"] = tc.amr
			}
			rec := stepUpRequest(t, oidcEnv(t, records, claims), &stepUpGenerator{notAfter: time.Now().Add(15 * time.Minute)})
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			c := tokenClaims(t, rec.Body.Bytes())
			assert.Contains(t, c["groups"], "krateo:loa:2")
			assert.Equal(t, tc.want, c["authentication_methods"])
		})
	}
}

// A step-up's token is signed before its audit record is written, however long
// that takes.
func TestStepUpSignsBeforeItIsAudited(t *testing.T) {
	rc := stepUpEnv(t, stepUpGold, map[string]any{"acr": "gold", "auth_time": float64(time.Now().Add(-time.Minute).Unix())})
	audit, records, audited := auditlogtest.Slow(t)
	route := StepUp(t.Context(), rc, StepUpOptions{KubeconfigGenerator: &stepUpGenerator{notAfter: time.Now().Add(15 * time.Minute)},
		Audit: audit, JwtPrivateKey: failureKey(t), JwtKeyID: "k"})
	req := httptest.NewRequest(http.MethodPost, StepUpPath+"?name=kc", nil)
	req.Header.Set("X-Auth-Code", "code")
	req.Header.Set("X-Code-Verifier", testCodeVerifier)
	rec := httptest.NewRecorder()
	auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, "success", auditlogtest.String(auditlogtest.Only(t, records), "krateo.audit.outcome"))
	iat, err := tokenClaims(t, rec.Body.Bytes()).GetIssuedAt()
	require.NoError(t, err)
	assert.LessOrEqual(t, iat.Unix(), audited.Unix())
}
