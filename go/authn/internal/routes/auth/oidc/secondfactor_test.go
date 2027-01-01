package oidc

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit/audittest"
	oidcv1alpha1 "github.com/krateo-platformops/authn/apis/authn/oidc/v1alpha1"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/restaction"
	xcontext "github.com/krateo-platformops/plumbing/context"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdklog "go.opentelemetry.io/otel/sdk/log"
)

// The OIDCConfig of a realm whose amr values are pwd, otp and pop.
const keycloakSecondFactor = `"secondFactor":{"methods":[{"value":"pwd","method":"password"},{"value":"otp","method":"otp"},{"value":"pop","method":"security_key"}]}`

func admins(t *testing.T, groups ...string) kubeconfig.GroupNames {
	t.Helper()
	n, err := kubeconfig.GroupNames{}.WithSecondFactor(groups)
	require.NoError(t, err)
	return n
}

func methodsOf(r sdklog.Record) []string {
	return auditlogtest.Strings(r, "krateo.audit.authentication.methods")
}

func withAmr(groups []any, amr any) map[string]any {
	c := map[string]any{"groups": groups}
	if amr != nil {
		c["amr"] = amr
	}
	return c
}

// The cases the proof must cover, through the real /oidc/login route and the
// real generator: no factor, a one-time code, a security key, a value twice, a
// claim that isn't a list, an unknown value. A refusal mints nothing, stores
// nothing, and is one denied record.
//
// okf-feature: second-factor
func TestLoginSecondFactor(t *testing.T) {
	listed := []any{"/admins", "/devs"}
	// Long enough that a random certificate in the answer never holds it by chance.
	const unknown = "unknown-second-factor"
	for _, tc := range []struct {
		name    string
		groups  []any
		amr     any
		want    int
		methods []string
	}{
		{"no factor, only the password", listed, []any{"pwd"}, http.StatusForbidden, []string{"password"}},
		{"a one-time code", listed, []any{"pwd", "otp"}, http.StatusOK, []string{"password", "otp"}},
		{"a security key", listed, []any{"pwd", "pop"}, http.StatusOK, []string{"password", "security_key"}},
		{"a value twice", listed, []any{"pwd", "otp", "otp"}, http.StatusOK, []string{"password", "otp"}},
		{"a group below the entry", []any{"/admins/ops"}, []any{"pwd"}, http.StatusForbidden, []string{"password"}},
		{"the claim is missing", listed, nil, http.StatusForbidden, nil},
		{"the claim is one string", listed, "otp", http.StatusForbidden, nil},
		{"the claim holds a non-string", listed, []any{"pwd", 1, "otp"}, http.StatusForbidden, nil},
		{"only values the mapping doesn't know", listed, []any{unknown, "hwk"}, http.StatusForbidden, nil},
		{"an empty claim, after the methods' maximum age", listed, []any{}, http.StatusForbidden, nil},
		{"an unlisted person needs none", []any{"/devs"}, []any{"pwd"}, http.StatusOK, []string{"password"}},
		{"a look-alike group needs none", []any{"/admins2", "admins"}, []any{"pwd"}, http.StatusOK, []string{"password"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			real := realgen.NewWith(t, admins(t, "/admins"))
			rec, records := loginRequestWith(t, oidcEnv(t, keycloakSecondFactor, withAmr(tc.groups, tc.amr)), real)
			require.Equal(t, tc.want, rec.Code, rec.Body.String())
			r := auditlogtest.Only(t, records)
			assert.Equal(t, tc.methods, methodsOf(r))
			assert.NotContains(t, rec.Body.String(), unknown, "an unknown value is never answered")
			if tc.want == http.StatusOK {
				assert.Equal(t, 1, real.CSRs())
				assert.Equal(t, "success", auditlogtest.String(r, "krateo.audit.outcome"))
				return
			}
			assert.Equal(t, "SecondFactorRequired", causeOf(t, rec))
			assert.NotContains(t, rec.Body.String(), "accessToken")
			assert.NotContains(t, rec.Body.String(), "admins", "the answer names no group")
			assert.Zero(t, real.CSRs())
			assert.Empty(t, real.Stored())
			assert.Equal(t, "denied", auditlogtest.String(r, "krateo.audit.outcome"))
			assert.Equal(t, "insufficient_assurance", auditlogtest.String(r, "krateo.audit.denial_reason"))
		})
	}
}

// An unknown value from the provider is in neither the record nor the log of
// the sign-in.
func TestLoginSecondFactorNeverRecordsAnUnknownValue(t *testing.T) {
	real := realgen.NewWith(t, admins(t, "/admins"))
	rec, records := loginRequestWith(t, oidcEnv(t, keycloakSecondFactor,
		withAmr([]any{"/admins"}, []any{"pwd", "otp", "canary-value"})), real)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	for _, r := range records.Records() {
		assert.NotContains(t, strings.ToLower(recordText(r)), "canary-value")
	}
}

func recordText(r sdklog.Record) string {
	var b strings.Builder
	b.WriteString(r.Body().AsString())
	for _, kv := range audittest.Attributes(r) {
		b.WriteString(string(kv.Key) + "=" + kv.Value.Emit() + " ")
	}
	return b.String()
}

// An OIDCConfig without spec.secondFactor proves nothing: a listed person is
// refused there, and an unlisted one signs in as ever.
//
// okf-feature: second-factor
func TestLoginWithoutTheBlockRefusesListedGroups(t *testing.T) {
	real := realgen.NewWith(t, admins(t, "/admins"))
	rec, records := loginRequestWith(t, oidcEnv(t, "", withAmr([]any{"/admins"}, []any{"pwd", "otp"})), real)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "SignInMethodNotAllowed", causeOf(t, rec))
	assert.Zero(t, real.CSRs())
	r := auditlogtest.OnlyDenied(t, records, "authn.login.oidc", "sign_in_method_not_allowed")
	assert.Empty(t, methodsOf(r), "an OIDCConfig that reads nothing states nothing")

	real = realgen.NewWith(t, admins(t, "/admins"))
	rec, _ = loginRequestWith(t, oidcEnv(t, "", withAmr([]any{"/devs"}, []any{"pwd"})), real)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
}

// With no list nothing is checked and nothing is refused, whatever the claim.
func TestLoginSecondFactorNeedsAList(t *testing.T) {
	real := realgen.NewWith(t, kubeconfig.GroupNames{})
	rec, records := loginRequestWith(t, oidcEnv(t, keycloakSecondFactor, withAmr([]any{"/admins"}, []any{"pwd"})), real)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Equal(t, []string{"password"}, methodsOf(auditlogtest.Only(t, records)), "the method is still recorded")
}

// The order: allowedGroups first, then the second factor.
func TestLoginSecondFactorComesAfterAllowedGroups(t *testing.T) {
	spec := keycloakSecondFactor + `,"allowedGroups":["/staff"]`
	real := realgen.NewWith(t, admins(t, "/admins"))
	rec, _ := loginRequestWith(t, oidcEnv(t, spec, withAmr([]any{"/admins"}, []any{"pwd"})), real)
	require.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, "GroupNotAllowed", causeOf(t, rec), "not sent off for a factor when they may not sign in at all")

	real = realgen.NewWith(t, admins(t, "/admins"))
	rec, _ = loginRequestWith(t, oidcEnv(t, spec, withAmr([]any{"/admins", "/staff"}, []any{"pwd"})), real)
	require.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, "SecondFactorRequired", causeOf(t, rec))
}

// A group a RESTAction adds counts: the check is on the final groups. And the
// proof is the validated token's alone, never the RESTAction's answer.
func TestLoginSecondFactorChecksGroupsAddedByARESTAction(t *testing.T) {
	run := func(t *testing.T, answer string, claims map[string]any) (*httptest.ResponseRecorder, *realgen.Gen) {
		snowplow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, answer)
		}))
		t.Cleanup(snowplow.Close)
		rc := oidcEnv(t, `"restActionRef":{"name":"enrich","namespace":"krateo-system"},`+keycloakSecondFactor, claims)
		base := xcontext.BuildContext(context.Background(), xcontext.WithAccessToken("authn-jwt"))
		base = context.WithValue(base, restaction.RestActionContextKey("snowplowURL"), snowplow.URL)
		real := realgen.NewWith(t, admins(t, "/admins"))
		route := Login(base, rc, LoginOptions{KubeconfigGenerator: real, JwtDuration: time.Hour, JwtPrivateKey: failureKey(t), JwtKeyID: "k"})
		req := httptest.NewRequest(http.MethodGet, Path+"?name=kc", nil)
		req.Header.Set("X-Auth-Code", "code")
		req.Header.Set("X-Code-Verifier", testCodeVerifier)
		rec := httptest.NewRecorder()
		route.Handler().ServeHTTP(rec, req)
		return rec, real
	}
	t.Run("the token's groups hold none, the RESTAction adds one", func(t *testing.T) {
		rec, real := run(t, `{"status":{"groups":["/admins"]}}`, withAmr([]any{"/devs"}, []any{"pwd"}))
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "SecondFactorRequired", causeOf(t, rec))
		assert.Zero(t, real.CSRs())
	})
	t.Run("the RESTAction can't supply the proof", func(t *testing.T) {
		rec, real := run(t, `{"status":{"groups":["/admins"],"amr":["pwd","otp"]}}`, withAmr([]any{"/devs"}, []any{"pwd"}))
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Zero(t, real.CSRs())
	})
	t.Run("proven, the added group is admitted", func(t *testing.T) {
		rec, real := run(t, `{"status":{"groups":["/admins"]}}`, withAmr([]any{"/devs"}, []any{"pwd", "otp"}))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 1, real.CSRs())
	})
}

// A bad spec.secondFactor (bypassing the schema) is authn's configuration
// failure, never a sign-in that merely proves nothing.
func TestLoginRefusesABadSecondFactorSpec(t *testing.T) {
	for name, block := range map[string]string{
		"a value twice":      `"secondFactor":{"methods":[{"value":"otp","method":"otp"},{"value":"otp","method":"password"}]}`,
		"unknown method":     `"secondFactor":{"methods":[{"value":"otp","method":"hardware"}]}`,
		"no methods":         `"secondFactor":{"methods":[]}`,
		"only a password":    `"secondFactor":{"methods":[{"value":"pwd","method":"password"},{"value":"b","method":"external_idp"}]}`,
		"value with a space": `"secondFactor":{"methods":[{"value":"o tp","method":"otp"}]}`,
	} {
		real := realgen.NewWith(t, kubeconfig.GroupNames{})
		rec, _ := loginRequestWith(t, oidcEnv(t, block, withAmr([]any{"/devs"}, []any{"pwd", "otp"})), real)
		require.Equal(t, http.StatusInternalServerError, rec.Code, name+": "+rec.Body.String())
		assert.Equal(t, "OIDCConfigInvalid", causeOf(t, rec), name)
		assert.Zero(t, real.CSRs(), name)
	}
}

// Step-up asked of an OIDCConfig with spec.secondFactor needs a proving value
// next to acr and auth_time, for everybody and not only for listed groups; an
// OIDCConfig without the block is as it was.
//
// okf-feature: second-factor
func TestStepUpChecksTheMethodToo(t *testing.T) {
	fresh := func(amr any, groups ...any) map[string]any {
		c := map[string]any{"acr": "gold", "auth_time": float64(time.Now().Add(-time.Minute).Unix()), "groups": groups}
		if amr != nil {
			c["amr"] = amr
		}
		return c
	}
	stepUp := func(t *testing.T, spec string, claims map[string]any, list ...string) (*httptest.ResponseRecorder, *stepUpGenerator, *realgen.Gen) {
		real := realgen.NewWith(t, admins(t, list...))
		gen := &stepUpGenerator{notAfter: time.Now().Add(time.Hour), real: real}
		rec := stepUpRequest(t, oidcEnv(t, spec, claims), gen)
		return rec, gen, real
	}
	block := `"stepUp":` + stepUpGold + `,` + keycloakSecondFactor

	t.Run("the level and the method", func(t *testing.T) {
		rec, gen, real := stepUp(t, block, fresh([]any{"pwd", "otp"}, "devs"))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 1, real.CSRs())
		assert.Equal(t, []string{"password", "otp"}, methodsOf(auditlogtest.Only(t, gen.records)))
	})
	t.Run("the level without a method, for an unlisted person too", func(t *testing.T) {
		rec, gen, real := stepUp(t, block, fresh([]any{"pwd"}, "devs"))
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "SecondFactorRequired", causeOf(t, rec))
		assert.Zero(t, real.CSRs())
		r := auditlogtest.OnlyDenied(t, gen.records, "authn.stepup.oidc", "insufficient_assurance")
		assert.Equal(t, []string{"password"}, methodsOf(r))
	})
	t.Run("the level with no claim at all", func(t *testing.T) {
		rec, _, real := stepUp(t, block, fresh(nil, "devs"))
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "SecondFactorRequired", causeOf(t, rec))
		assert.Zero(t, real.CSRs())
	})
	t.Run("the method without the level", func(t *testing.T) {
		c := fresh([]any{"pwd", "otp"}, "devs")
		c["acr"] = "silver"
		rec, _, real := stepUp(t, block, c)
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "InsufficientAssurance", causeOf(t, rec), "the level is the first thing refused")
		assert.Zero(t, real.CSRs())
	})
	t.Run("neither", func(t *testing.T) {
		c := fresh([]any{"pwd"}, "devs")
		c["acr"] = "silver"
		rec, _, _ := stepUp(t, block, c)
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "InsufficientAssurance", causeOf(t, rec))
	})
	recording := `"stepUp":` + stepUpGold + `,` + strings.Replace(keycloakSecondFactor, `{"methods"`, `{"stepUp":"Record","methods"`, 1)
	t.Run("Record: without a method it is granted, and the record says what came", func(t *testing.T) {
		rec, gen, real := stepUp(t, recording, fresh([]any{"pwd"}, "devs"))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 1, real.CSRs())
		assert.Equal(t, []string{"password"}, methodsOf(auditlogtest.Only(t, gen.records)))
	})
	t.Run("Record: with the method the record says so", func(t *testing.T) {
		rec, gen, _ := stepUp(t, recording, fresh([]any{"pwd", "otp"}, "devs"))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, []string{"password", "otp"}, methodsOf(auditlogtest.Only(t, gen.records)))
	})
	t.Run("Record: no claim at all is granted, with no method on the record", func(t *testing.T) {
		rec, gen, _ := stepUp(t, recording, fresh(nil, "devs"))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Empty(t, methodsOf(auditlogtest.Only(t, gen.records)))
	})
	t.Run("Record: the level is still required", func(t *testing.T) {
		c := fresh([]any{"pwd", "otp"}, "devs")
		c["acr"] = "silver"
		rec, _, real := stepUp(t, recording, c)
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "InsufficientAssurance", causeOf(t, rec))
		assert.Zero(t, real.CSRs())
	})
	t.Run("Record: a listed person needs the proof all the same", func(t *testing.T) {
		rec, _, real := stepUp(t, recording, fresh([]any{"pwd"}, "/admins"), "/admins")
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "SecondFactorRequired", causeOf(t, rec))
		assert.Zero(t, real.CSRs())
	})
	t.Run("an unknown stepUp value is a fault of the configuration", func(t *testing.T) {
		rec, _, real := stepUp(t, strings.Replace(recording, `"Record"`, `"Maybe"`, 1), fresh([]any{"pwd", "otp"}, "devs"))
		require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
		assert.Zero(t, real.CSRs())
	})
	t.Run("an OIDCConfig without the block is as it was", func(t *testing.T) {
		rec, _, real := stepUp(t, `"stepUp":`+stepUpGold, fresh([]any{"pwd"}, "devs"))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.Equal(t, 1, real.CSRs())
	})
	t.Run("a listed person without the block: not allowed, as a sign-in", func(t *testing.T) {
		rec, _, real := stepUp(t, `"stepUp":`+stepUpGold, fresh([]any{"pwd", "otp"}, "/admins"), "/admins")
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "SignInMethodNotAllowed", causeOf(t, rec))
		assert.Zero(t, real.CSRs())
	})
}

// The log line somebody reads on a running installation before they turn Record
// into Require: it says whether the provider proved the second factor and by
// which of the mapping's methods, and never what the provider sent. The values
// are the ones Keycloak sends with a code, with a code app set up in the same
// round, and with no method at all.
func TestStepUpGrantedLineSaysWhatTheProviderProved(t *testing.T) {
	recording := strings.Replace(keycloakSecondFactor, `{"methods"`, `{"stepUp":"Record","methods"`, 1)
	for _, tc := range []struct {
		name    string
		spec    string
		amr     []any
		proven  any
		methods any
	}{
		{"Record, a code", recording, []any{"otp", "pwd"}, true, []any{"password", "otp"}},
		{"Record, a code app set up in this round", recording, []any{"pwd"}, false, []any{"password"}},
		{"Record, no method", recording, []any{}, false, []any{}},
		{"Record, a value outside the mapping", recording, []any{"pwd", "canary-method"}, false, []any{"password"}},
		{"Require, a code", keycloakSecondFactor, []any{"otp", "pwd"}, true, []any{"password", "otp"}},
		{"no block", "", []any{"otp", "pwd"}, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := `"stepUp":` + stepUpGold
			if tc.spec != "" {
				spec += "," + tc.spec
			}
			rc := oidcEnv(t, spec, map[string]any{
				"acr": "gold", "auth_time": float64(time.Now().Add(-time.Minute).Unix()), "groups": []any{"devs"}, "amr": tc.amr,
			})
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			audit, _ := auditlogtest.New(t)
			gen := &stepUpGenerator{notAfter: time.Now().Add(time.Hour), real: realgen.NewWith(t, admins(t))}
			route := StepUp(t.Context(), rc, StepUpOptions{KubeconfigGenerator: gen, Audit: audit, JwtPrivateKey: key, JwtKeyID: "k"})

			var log bytes.Buffer
			req := httptest.NewRequest(http.MethodPost, StepUpPath+"?name=kc", nil)
			req.Header.Set("X-Auth-Code", "code")
			req.Header.Set("X-Code-Verifier", testCodeVerifier)
			req = req.WithContext(zerolog.New(&log).WithContext(req.Context()))
			rec := httptest.NewRecorder()
			auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			var granted []map[string]any
			for _, line := range strings.Split(strings.TrimSpace(log.String()), "\n") {
				var m map[string]any
				require.NoError(t, json.Unmarshal([]byte(line), &m), line)
				if m["message"] == "step-up granted" {
					granted = append(granted, m)
				}
			}
			require.Len(t, granted, 1, log.String())
			assert.Equal(t, "info", granted[0]["level"])
			assert.Equal(t, tc.proven, granted[0]["secondFactorProven"])
			assert.Equal(t, tc.methods, granted[0]["methods"])
			assert.NotContains(t, log.String(), "canary-method")
		})
	}
}

func TestCheckStepUpMethod(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	cfg := &stepUpConfig{acrValues: []string{"gold"}, maxAge: 5 * time.Minute, ttl: 15 * time.Minute}
	m, err := kubeconfig.NewSecondFactorMapping("", []kubeconfig.MethodMapping{{Value: "otp", Method: "otp"}, {Value: "pwd", Method: "password"}})
	require.NoError(t, err)
	tok := func(proof kubeconfig.SecondFactorProof) idToken {
		return idToken{acr: "gold", authTime: now.Add(-time.Minute), proof: proof}
	}
	assert.NoError(t, checkStepUp(cfg, tok(m.Read(map[string]any{"amr": []any{"pwd", "otp"}})), now))
	assert.NoError(t, checkStepUp(cfg, tok(kubeconfig.SecondFactorProof{}), now), "no block: unchanged")
	err = checkStepUp(cfg, tok(m.Read(map[string]any{"amr": []any{"pwd"}})), now)
	require.Error(t, err)
	assert.Equal(t, kubeconfig.RefusalInsufficientAssurance, kubeconfig.RefusalOf(err))
	assert.True(t, isStepUpCheck(err))
}

// GET /strategies offers secondFactorAuthCodeURL where both blocks are set: the
// sign-in address with the step-up's acr_values and no max_age.
func TestSecondFactorExtensions(t *testing.T) {
	sf := &oidcv1alpha1.OIDCSecondFactor{Methods: []oidcv1alpha1.OIDCSecondFactorMethod{{Value: "otp", Method: "otp"}}}
	up := &oidcv1alpha1.OIDCStepUp{AcrValues: []string{"gold", "urn:loa:2"}}

	ext, err := SecondFactorExtensions(sf, up, "https://idp.example/auth?client_id=portal&max_age=300&state=x")
	require.NoError(t, err)
	require.Len(t, ext, 1)
	assert.Contains(t, ext, "secondFactorAuthCodeURL")
	u := ext["secondFactorAuthCodeURL"]
	assert.Contains(t, u, "acr_values=gold+urn%3Aloa%3A2")
	assert.Contains(t, u, "client_id=portal")
	assert.NotContains(t, u, "max_age", "the person is in their session: only the factor is asked")

	for name, args := range map[string][2]any{"no secondFactor": {nil, up}, "no stepUp": {sf, nil}} {
		var a *oidcv1alpha1.OIDCSecondFactor
		var b *oidcv1alpha1.OIDCStepUp
		if args[0] != nil {
			a = args[0].(*oidcv1alpha1.OIDCSecondFactor)
		}
		if args[1] != nil {
			b = args[1].(*oidcv1alpha1.OIDCStepUp)
		}
		ext, err := SecondFactorExtensions(a, b, "https://idp.example/auth")
		assert.NoError(t, err, name)
		assert.Empty(t, ext, name)
	}
	_, err = SecondFactorExtensions(sf, &oidcv1alpha1.OIDCStepUp{}, "https://idp.example/auth")
	assert.Error(t, err, "a misconfigured step-up is not advertised")
	_, err = SecondFactorExtensions(sf, up, "not a url")
	assert.Error(t, err)
}
