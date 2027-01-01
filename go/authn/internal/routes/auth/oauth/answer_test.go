package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/restaction"
	"github.com/krateo-platformops/authn/internal/logtest/gentest"
	xcontext "github.com/krateo-platformops/plumbing/context"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

func TestAnswerHasTheKubeconfigOnlyWhenSwitchedOn(t *testing.T) {
	base, rc := signInServer(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	gentest.CheckAnswer(t, key, &fakeGenerator{}, func(gen kubeconfig.Generator, rec *auditlog.Recorder, on bool) (http.Handler, *http.Request) {
		req := httptest.NewRequest(http.MethodGet, Path+"?name=gh", nil)
		req.Header.Set("X-Auth-Code", "code")
		return Login(base, rc, LoginOptions{KubeconfigGenerator: gen, Audit: rec, JwtDuration: time.Hour,
			JwtPrivateKey: key, JwtKeyID: "k", ReturnKubeconfig: on}).Handler(), req
	})
}

// signInServer serves the OAuthConfig "gh", its provider and snowplow, so that
// a login of alice's gets as far as the generator. It returns the route's base
// context and the apiserver's config.
func signInServer(t *testing.T) (context.Context, *rest.Config) {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			_, _ = io.WriteString(w, `{"access_token":"at","token_type":"bearer"}`)
		case "/apis/oauth.authn.krateo.io/v1alpha1/namespaces/krateo-system/oauthconfigs/gh":
			fmt.Fprintf(w, `{"apiVersion":"oauth.authn.krateo.io/v1alpha1","kind":"OAuthConfig","metadata":{"name":"gh","namespace":"krateo-system"},
				"spec":{"clientID":"portal","clientSecretRef":{"name":"gh","namespace":"krateo-system","key":"clientSecret"},
				"authURL":"%[1]s/auth","tokenURL":"%[1]s/token","redirectURL":"https://portal.example/auth","scopes":["user"],
				"restActionRef":{"name":"userinfo","namespace":"krateo-system"}}}`, srv.URL)
		case "/api/v1/namespaces/krateo-system/secrets/gh":
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"gh","namespace":"krateo-system"},"data":{"clientSecret":%q}}`,
				base64.StdEncoding.EncodeToString([]byte("s3cret")))
		default: // snowplow's answer to the RESTAction
			_, _ = io.WriteString(w, `{"status":{"subject":"1001","name":"Alice","preferredUsername":"alice","groups":["devs"]}}`)
		}
	}))
	t.Cleanup(srv.Close)
	base := xcontext.BuildContext(context.Background(), xcontext.WithAccessToken("authn-token"))
	base = context.WithValue(base, restaction.RestActionContextKey("snowplowURL"), srv.URL)
	return base, &rest.Config{Host: srv.URL}
}
