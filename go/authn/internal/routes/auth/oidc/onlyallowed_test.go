package oidc

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/restaction"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	xcontext "github.com/krateo-platformops/plumbing/context"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// namesWith is the operator's rule about group names: groups.reserved,
// requireFullPath and secondFactor.requiredGroups.
func namesWith(t *testing.T, reserved []string, fullPath bool, secondFactor ...string) kubeconfig.GroupNames {
	t.Helper()
	n, err := kubeconfig.NewGroupNames(reserved, fullPath)
	require.NoError(t, err)
	n, err = n.WithSecondFactor(secondFactor)
	require.NoError(t, err)
	return n
}

const onlyDevs = `"allowedGroups":["/devs"],"onlyAllowedGroups":true`

// Through the real /oidc/login route and the real generator: the identity gets
// only the admitted groups, and the certificate's O, the token and the
// answer's groups all show the same list.
//
// okf-feature: allowed-groups
func TestLoginIssuesOnlyTheAdmittedGroups(t *testing.T) {
	both := withAmr([]any{"/admins", "/devs"}, []any{"pwd", "otp"})

	t.Run("two groups, one admitted", func(t *testing.T) {
		real := realgen.New(t)
		rec, records := loginRequestWith(t, oidcEnv(t, onlyDevs, both), real)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Equal(t, 1, real.CSRs())
		assert.ElementsMatch(t, []string{"/devs", userinfo.HumanGroup}, real.CSRGroups(t)[0], "the certificate's O")
		assert.ElementsMatch(t, []any{"/devs", userinfo.HumanGroup}, tokenGroups(t, rec.Body.Bytes()), "the token")
		assert.NotContains(t, rec.Body.String(), "/admins", "the answer names no left-out group")
		assert.Equal(t, "success", auditlogtest.String(auditlogtest.Only(t, records), "krateo.audit.outcome"))
	})
	t.Run("the field is off or absent: every group, as ever", func(t *testing.T) {
		for name, spec := range map[string]string{
			"absent": `"allowedGroups":["/devs"]`,
			"false":  `"allowedGroups":["/devs"],"onlyAllowedGroups":false`,
			"empty":  ``,
		} {
			real := realgen.New(t)
			rec, _ := loginRequestWith(t, oidcEnv(t, spec, both), real)
			require.Equal(t, http.StatusOK, rec.Code, name+": "+rec.Body.String())
			assert.ElementsMatch(t, []string{"/admins", "/devs", userinfo.HumanGroup}, real.CSRGroups(t)[0], name)
		}
	})
	t.Run("nothing left is 403 GroupNotAllowed", func(t *testing.T) {
		real := realgen.New(t)
		rec, records := loginRequestWith(t, oidcEnv(t, onlyDevs, withAmr([]any{"/admins"}, nil)), real)
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "GroupNotAllowed", causeOf(t, rec))
		assert.Zero(t, real.CSRs())
		assert.Empty(t, real.Stored())
		assert.Equal(t, "denied", auditlogtest.String(auditlogtest.Only(t, records), "krateo.audit.outcome"))
	})
	t.Run("a path is not its bare name, and a prefix is not a match", func(t *testing.T) {
		real := realgen.New(t)
		rec, _ := loginRequestWith(t, oidcEnv(t, `"allowedGroups":["/admins"],"onlyAllowedGroups":true`,
			withAmr([]any{"admins", "/admins2", "/admins/x"}, nil)), real)
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "GroupNotAllowed", causeOf(t, rec))

		real = realgen.New(t)
		rec, _ = loginRequestWith(t, oidcEnv(t, `"allowedGroups":["/admins"],"onlyAllowedGroups":true`,
			withAmr([]any{"admins", "/admins", "/admins/x"}, nil)), real)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.ElementsMatch(t, []string{"/admins", userinfo.HumanGroup}, real.CSRGroups(t)[0])
	})
}

// What isn't issued isn't judged: a left-out group that groups.reserved,
// requireFullPath, the system groups or secondFactor.requiredGroups would
// refuse doesn't refuse the person; without the field it does.
func TestOnlyAllowedGroupsLeavesOutWhatTheOtherChecksWouldRefuse(t *testing.T) {
	for _, tc := range []struct {
		name   string
		names  kubeconfig.GroupNames
		left   string // the group the other check refuses
		amr    any
		refuse string
	}{
		{"groups.reserved", namesWith(t, []string{"team:"}, false), "team:x", nil, ""},
		{"requireFullPath", namesWith(t, nil, true), "devs", nil, ""},
		{"a system group", kubeconfig.GroupNames{}, "system:masters", nil, ""},
		{"secondFactor.requiredGroups", namesWith(t, nil, false, "/staff"), "/staff", []any{"pwd"}, "SecondFactorRequired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			groups := []any{"/devs", tc.left}
			real := realgen.NewWith(t, tc.names)
			rec, _ := loginRequestWith(t, oidcEnv(t, keycloakSecondFactor+","+onlyDevs, withAmr(groups, tc.amr)), real)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			assert.ElementsMatch(t, []string{"/devs", userinfo.HumanGroup}, real.CSRGroups(t)[0])

			// The same groups without the field are judged (and, with /staff, the same person).
			real = realgen.NewWith(t, tc.names)
			rec, _ = loginRequestWith(t, oidcEnv(t, keycloakSecondFactor+`,"allowedGroups":["/devs","`+tc.left+`"]`, withAmr(groups, tc.amr)), real)
			assert.NotEqual(t, http.StatusOK, rec.Code, "the control: %s", rec.Body.String())
			if tc.refuse != "" {
				assert.Equal(t, tc.refuse, causeOf(t, rec))
			}
		})
	}
}

// A group an admitted listed group is judged as ever: only the left-out are
// not.
func TestOnlyAllowedGroupsStillChecksTheIssuedOnes(t *testing.T) {
	names := namesWith(t, nil, false, "/devs")
	real := realgen.NewWith(t, names)
	rec, _ := loginRequestWith(t, oidcEnv(t, keycloakSecondFactor+","+onlyDevs, withAmr([]any{"/devs", "/other"}, []any{"pwd"})), real)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "SecondFactorRequired", causeOf(t, rec))
	assert.Zero(t, real.CSRs())
}

// The filter takes the FINAL groups: after a RESTAction, whatever it added.
func TestOnlyAllowedGroupsFiltersWhatARESTActionAdded(t *testing.T) {
	run := func(t *testing.T, answer string) (*httptest.ResponseRecorder, *realgen.Gen) {
		snowplow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, answer)
		}))
		t.Cleanup(snowplow.Close)
		rc := oidcEnv(t, `"restActionRef":{"name":"enrich","namespace":"krateo-system"},`+onlyDevs, map[string]any{"groups": []any{"/idp-only"}})
		base := xcontext.BuildContext(context.Background(), xcontext.WithAccessToken("authn-jwt"))
		base = context.WithValue(base, restaction.RestActionContextKey("snowplowURL"), snowplow.URL)
		real := realgen.New(t)
		route := Login(base, rc, LoginOptions{KubeconfigGenerator: real, JwtDuration: time.Hour, JwtPrivateKey: failureKey(t), JwtKeyID: "k"})
		req := httptest.NewRequest(http.MethodGet, Path+"?name=kc", nil)
		req.Header.Set("X-Auth-Code", "code")
		req.Header.Set("X-Code-Verifier", testCodeVerifier)
		rec := httptest.NewRecorder()
		route.Handler().ServeHTTP(rec, req)
		return rec, real
	}
	t.Run("the RESTAction adds an admitted group and a left-out one", func(t *testing.T) {
		rec, real := run(t, `{"status":{"groups":["/idp-only","/devs","/extra"]}}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		assert.ElementsMatch(t, []string{"/devs", userinfo.HumanGroup}, real.CSRGroups(t)[0])
	})
	t.Run("the RESTAction adds none that is admitted", func(t *testing.T) {
		rec, real := run(t, `{"status":{"groups":["/idp-only","/extra"]}}`)
		require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		assert.Equal(t, "GroupNotAllowed", causeOf(t, rec))
		assert.Zero(t, real.CSRs())
	})
}

// Step-up keeps its level and the filter: the credential carries only the
// admitted groups plus krateo:loa:2.
//
// okf-feature: allowed-groups
func TestStepUpIssuesOnlyTheAdmittedGroups(t *testing.T) {
	claims := map[string]any{"acr": "gold", "auth_time": float64(time.Now().Add(-time.Minute).Unix()), "groups": []any{"/devs", "/other"}}
	gen := &stepUpGenerator{notAfter: time.Now().Add(time.Hour)}
	rec := stepUpRequest(t, oidcEnv(t, `"stepUp":`+stepUpGold+`,`+onlyDevs, claims), gen)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Len(t, gen.stepUps, 1)
	assert.Equal(t, []string{"/devs", userinfo.HumanGroup, "krateo:loa:2"}, gen.stepUps[0].GetGroups())
	assert.ElementsMatch(t, []any{"/devs", userinfo.HumanGroup, "krateo:loa:2"}, tokenGroups(t, rec.Body.Bytes()))

	gen = &stepUpGenerator{notAfter: time.Now().Add(time.Hour)}
	claims["acr"] = "silver"
	rec = stepUpRequest(t, oidcEnv(t, `"stepUp":`+stepUpGold+`,`+onlyDevs, claims), gen)
	require.Equal(t, http.StatusForbidden, rec.Code, "the level is still checked")
	assert.Equal(t, "InsufficientAssurance", causeOf(t, rec))

	gen = &stepUpGenerator{notAfter: time.Now().Add(time.Hour)}
	claims["acr"] = "gold"
	claims["groups"] = []any{"/other"}
	rec = stepUpRequest(t, oidcEnv(t, `"stepUp":`+stepUpGold+`,`+onlyDevs, claims), gen)
	require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
	assert.Equal(t, "GroupNotAllowed", causeOf(t, rec))
	assert.Empty(t, gen.stepUps)
}

// An object that bypassed the schema, with onlyAllowedGroups and no
// allowedGroups, is authn's configuration failure.
//
// okf-feature: allowed-groups
func TestOnlyAllowedGroupsWithoutAllowedGroupsIsInvalid(t *testing.T) {
	for name, spec := range map[string]string{
		"absent": `"onlyAllowedGroups":true`,
		"empty":  `"allowedGroups":[],"onlyAllowedGroups":true`,
	} {
		real := realgen.New(t)
		rec, _ := loginRequestWith(t, oidcEnv(t, spec, withAmr([]any{"/devs"}, nil)), real)
		require.Equal(t, http.StatusInternalServerError, rec.Code, name+": "+rec.Body.String())
		assert.Equal(t, "OIDCConfigInvalid", causeOf(t, rec), name)
		assert.Zero(t, real.CSRs(), name)
	}
}
