package oidc

import (
	"context"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/restaction"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/krateo-platformops/authn/internal/routes"
	xcontext "github.com/krateo-platformops/plumbing/context"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// The SHA-256 of testIssuer, a line feed and the id, computed outside Go.
const (
	hashOfUser1 = "e97ee8e8fd0eacbef283e9045f0b6a231d87fea870b47b4c579e8f48ebce05c7" // idp-user-1
	hashOfUser2 = "910f10a1373dd1b119b2d4c6c1e66bdd3be2ab791f706474a34c0319d424a0dd" // idp-user-2
)

// accountRun is one sign-in or step-up: the token's claims, and what it logged
// and recorded.
type accountRun struct {
	claims jwt.MapClaims
	gen    *stepUpGenerator
	logs   string
	audit  string
	keys   []string
}

// runAccount signs in, or steps up, at rc with the setting on or off. query is
// added to the request's.
func runAccount(t *testing.T, base context.Context, rc *rest.Config, stepUp, on bool, query string) accountRun {
	t.Helper()
	gen := &stepUpGenerator{notAfter: time.Now().Add(15 * time.Minute)}
	audit, records := auditlogtest.New(t)
	var route routes.Route
	if stepUp {
		route = StepUp(base, rc, StepUpOptions{KubeconfigGenerator: gen, Audit: audit, JwtPrivateKey: failureKey(t), JwtKeyID: "k", AccountHash: on})
	} else {
		route = Login(base, rc, LoginOptions{KubeconfigGenerator: gen, Audit: audit, JwtDuration: time.Hour, JwtPrivateKey: failureKey(t), JwtKeyID: "k", AccountHash: on})
	}
	req := httptest.NewRequest(route.Method(), route.Pattern()+"?name=kc"+query, nil)
	req.Header.Set("X-Auth-Code", "code")
	req.Header.Set("X-Code-Verifier", testCodeVerifier)
	req, logs := logtest.Request(req)
	rec := httptest.NewRecorder()
	auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)
	audit.Wait()
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	r := auditlogtest.Only(t, records)
	said := r.Body().String()
	for _, kv := range audittest.Attributes(r) {
		said += "\n" + kv.Value.String()
	}
	return accountRun{claims: tokenClaims(t, rec.Body.Bytes()), gen: gen, logs: logs.String(), audit: said, keys: auditlogtest.Keys(r)}
}

// goldClaims are an ID token's that a step-up accepts, with more claims.
func goldClaims(more map[string]any) map[string]any {
	c := map[string]any{"acr": "gold", "auth_time": float64(time.Now().Add(-time.Minute).Unix())}
	maps.Copy(c, more)
	return c
}

// The token of a sign-in and of a step-up can say which account signed in, as a
// hash of the ID token's issuer and id: the same for one account, and different
// for two accounts with one username.
func TestTheTokenSaysWhichAccountSignedIn(t *testing.T) {
	for sub, want := range map[string]string{"idp-user-1": hashOfUser1, "idp-user-2": hashOfUser2} {
		rc := stepUpEnv(t, stepUpGold, goldClaims(map[string]any{"sub": sub}))
		for _, stepUp := range []bool{false, true} {
			got := runAccount(t, t.Context(), rc, stepUp, true, "").claims
			assert.Equal(t, "alice", got["username"])
			assert.Equal(t, want, got["account_hash"], "%s, step-up %v", sub, stepUp)
		}
	}
}

// Nothing but the ID token names the account: not the request, the UserInfo
// endpoint or a RESTAction's answer. It is the identity the credential is issued
// for, whose issuer and id are the stored claim's.
func TestOnlyTheIDTokenNamesTheAccount(t *testing.T) {
	const other = `"iss":"https://other.example","issuer":"https://other.example","sub":"other","subject":"other","account_hash":"` + hashOfUser2 + `"`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/userinfo" {
			_, _ = io.WriteString(w, `{`+other+`,"name":"Alice"}`)
			return
		}
		_, _ = io.WriteString(w, `{"status":{`+other+`,"groups":["ops"]}}`)
	}))
	t.Cleanup(srv.Close)
	base := xcontext.BuildContext(context.Background(), xcontext.WithAccessToken("authn-jwt"))
	base = context.WithValue(base, restaction.RestActionContextKey("snowplowURL"), srv.URL)
	rc := oidcEnv(t, `"userInfoURL":"`+srv.URL+`/userinfo","restActionRef":{"name":"enrich","namespace":"krateo-system"},"stepUp":`+stepUpGold,
		goldClaims(map[string]any{"name": nil}))

	for _, stepUp := range []bool{false, true} {
		got := runAccount(t, base, rc, stepUp, true, "&iss=https://other.example&issuer=https://other.example&sub=other&subject=other&account_hash="+hashOfUser2)
		assert.Contains(t, got.claims["groups"], "ops", "the RESTAction was asked")
		assert.Equal(t, hashOfUser1, got.claims["account_hash"], "step-up %v", stepUp)
		issued := slices.Concat(got.gen.sessions, got.gen.stepUps)
		require.Len(t, issued, 1)
		assert.Equal(t, testIssuer, issued[0].GetSubject().Issuer)
		assert.Equal(t, "idp-user-1", issued[0].GetSubject().ID)
	}
}

// Off, the token has the claims it always had. On, it has one more, and the log
// lines and the audit record are the same: neither has the hash, or more of the
// issuer and id than before.
func TestOffTheTokenDoesNotSayWhichAccount(t *testing.T) {
	rc := stepUpEnv(t, stepUpGold, goldClaims(nil))
	for _, stepUp := range []bool{false, true} {
		off, on := runAccount(t, t.Context(), rc, stepUp, false, ""), runAccount(t, t.Context(), rc, stepUp, true, "")
		assert.NotContains(t, off.claims, "account_hash", "step-up %v", stepUp)
		require.Contains(t, on.claims, "account_hash", "step-up %v", stepUp)
		delete(on.claims, "account_hash")
		assert.Equal(t, slices.Sorted(maps.Keys(off.claims)), slices.Sorted(maps.Keys(on.claims)))
		for _, c := range []string{"username", "sub", "groups", "principal", "auth_time"} {
			assert.Equal(t, off.claims[c], on.claims[c], c)
		}

		require.NotEmpty(t, strings.TrimSpace(on.logs), "nothing was logged, so nothing was checked")
		assert.Equal(t, strings.Count(off.logs, "\n"), strings.Count(on.logs, "\n"), on.logs)
		assert.Equal(t, off.keys, on.keys, "the audit record's attributes")
		for where, said := range map[string][2]string{"log": {off.logs, on.logs}, "audit record": {off.audit, on.audit}} {
			assert.NotContains(t, said[1], hashOfUser1, where)
			assert.NotContains(t, said[1], "account_hash", where)
			for _, part := range []string{testIssuer, "idp-user-1"} {
				assert.Equal(t, strings.Count(said[0], part), strings.Count(said[1], part), "%s: %s", where, part)
			}
		}
	}
}

// An id there is no hash of costs the claim, never the sign-in.
func TestAnAccountWithoutAHashStillSignsIn(t *testing.T) {
	rc := stepUpEnv(t, stepUpGold, goldClaims(map[string]any{"sub": "idp\nuser"}))
	for _, stepUp := range []bool{false, true} {
		got := runAccount(t, t.Context(), rc, stepUp, true, "").claims
		assert.Equal(t, "alice", got["username"])
		assert.NotContains(t, got, "account_hash", "step-up %v", stepUp)
	}
}
