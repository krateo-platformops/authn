package main

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/encode"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/auth/oidc"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// routeOptions.AccountHash reaches the OIDC sign-in and the step-up, whose tokens
// then say which account signed in, as a hash. authn's own token, which it sends
// to snowplow during both, never does.
func TestAccountHashReachesTheOIDCRoutes(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	const issuer = "https://idp.example"
	var own []string // the bearer tokens snowplow got
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/oidc.authn.krateo.io/v1alpha1/namespaces/krateo-system/oidcconfigs/kc":
			_, _ = fmt.Fprintf(w, `{"apiVersion":"oidc.authn.krateo.io/v1alpha1","kind":"OIDCConfig","metadata":{"name":"kc","namespace":"krateo-system"},
				"spec":{"issuer":%q,"authorizationURL":"https://idp.example/auth","tokenURL":"%s/idp/token","redirectURI":"https://portal.example/auth",
				"clientID":"portal","restActionRef":{"name":"enrich","namespace":"krateo-system"},"stepUp":{"acrValues":["gold"]}}}`, issuer, srv.URL)
		case "/idp/token":
			claims, _ := json.Marshal(map[string]any{"iss": issuer, "sub": "1", "aud": "portal", "exp": time.Now().Add(time.Hour).Unix(),
				"acr": "gold", "auth_time": time.Now().Add(-time.Minute).Unix(), "preferred_username": "alice", "name": "Alice",
				"picture": "p", "email": "alice@example.com", "groups": []string{"devs"}})
			_, _ = fmt.Fprintf(w, `{"access_token":"at","id_token":"e30.%s.sig"}`, base64.RawURLEncoding.EncodeToString(claims))
		case "/call/read":
			own = append(own, strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			_, _ = io.WriteString(w, `{"status":{}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`)
		}
	}))
	t.Cleanup(srv.Close)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	for on, want := range map[bool]jwtutil.AccountHash{true: jwtutil.NewAccountHash(issuer, "1"), false: ""} {
		own = nil
		healthy := int32(1)
		all, err := buildRoutes(routeOptions{RestConfig: &rest.Config{Host: srv.URL}, Generator: &mintCounter{}, PrivateKey: key, KeyID: "k",
			JwtDuration: time.Hour, ServiceAccountAudience: "authn", SelfUsername: "authn", SnowplowURL: srv.URL, Healthy: &healthy,
			Version: "test", ServiceName: "authn", AccountHash: on})
		require.NoError(t, err)
		h := routes.Serve(all, testLogger())
		for path, method := range map[string]string{oidc.Path: http.MethodGet, oidc.StepUpPath: http.MethodPost} {
			req := httptest.NewRequest(method, path+"?name=kc", nil)
			req.Header.Set("X-Auth-Code", "code")
			req.Header.Set("X-Code-Verifier", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
			resp := httptest.NewRecorder()
			h.ServeHTTP(resp, req)
			require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
			var out struct {
				AccessToken string `json:"accessToken"`
			}
			require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &out))
			got, err := jwtutil.Validate(&key.PublicKey, out.AccessToken)
			require.NoError(t, err)
			assert.Equal(t, "alice", got.Username)
			assert.Equal(t, want, got.AccountHash, "%s, on %v", path, on)
		}
		require.Len(t, own, 2, "snowplow was asked at both")
		for _, tok := range own {
			got, err := jwtutil.Validate(&key.PublicKey, tok)
			require.NoError(t, err)
			assert.Equal(t, "authn", got.Username)
			assert.Empty(t, got.AccountHash, "authn's own token, on %v", on)
		}
	}
}

// main reads the variable the chart renders, off by default, and hands it to the
// routes. Read from the source: main can't sign anybody in without a signer.
func TestMainHandsOnAccountHash(t *testing.T) {
	src, err := os.ReadFile("main.go")
	require.NoError(t, err)
	assert.Contains(t, string(src), `accountHash := flag.Bool("signin-account-hash", env.Bool(encode.EnvAccountHash, false),`)
	assert.Regexp(t, `\n\t\tAccountHash:\s+\*accountHash,\n`, string(src))
}

// signIn.accountHash reaches authn only when it is on, so default values render
// what they did; the variable can't also be set through env.*, and the schema
// takes a boolean only.
func TestChartSignInAccountHash(t *testing.T) {
	for _, off := range [][]string{nil, {"signIn.accountHash=false"}, {"signIn.returnKubeconfig=true"}} {
		out, err := renderChart(t, off...)
		require.NoError(t, err, out)
		assert.NotContains(t, out, encode.EnvAccountHash, "%v", off)
	}
	out, err := renderChart(t, "signIn.accountHash=true")
	require.NoError(t, err, out)
	assert.Equal(t, 1, strings.Count(out, encode.EnvAccountHash+`: "true"`))
	assert.Contains(t, out, encode.EnvReturnKubeconfig+`: "false"`)

	for _, set := range [][]string{{"env.AUTHN_SIGNIN_ACCOUNT_HASH=yes"}, {"signIn.accountHash=true", "env.AUTHN_SIGNIN_ACCOUNT_HASH=yes"}} {
		out, err = renderChart(t, set...)
		require.Error(t, err, out)
		assert.Contains(t, out, "set signIn.accountHash instead")
	}
	out, err = renderChart(t, "signIn.accountHash=yes-please")
	assert.Error(t, err, "the schema wants a boolean:\n%s", out)
}
