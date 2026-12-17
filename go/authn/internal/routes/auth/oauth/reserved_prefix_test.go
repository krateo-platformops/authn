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

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/restaction"
	xcontext "github.com/krateo-platformops/plumbing/context"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// A RESTAction answer whose groups hold a group under a delegation prefix is
// refused at sign-in by the real generator, nothing minted; without it the
// sign-in works (the control).
func TestLoginRefusesTheReservedPrefix(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	for _, tc := range []struct {
		answer string
		code   int
	}{
		{`["devs","krateo:incident-analysis:tenant-a"]`, http.StatusForbidden},
		{`["devs"]`, http.StatusOK},
		{`["devs","krateo:pam:ops"]`, http.StatusForbidden}, // built-in reserved prefix
	} {
		snowplow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"status":{"subject":"1001","name":"Alice","preferredUsername":"alice","groups":`+tc.answer+`}}`)
		}))
		t.Cleanup(snowplow.Close)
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
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)

		base := xcontext.BuildContext(context.Background(), xcontext.WithAccessToken("authn-token"))
		base = context.WithValue(base, restaction.RestActionContextKey("snowplowURL"), snowplow.URL)
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		real := realgen.New(t, "krateo:incident-analysis:")
		route := Login(base, &rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: real, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
		req := httptest.NewRequest(http.MethodGet, Path+"?name=gh", nil)
		req.Header.Set("X-Auth-Code", "code")
		rec := httptest.NewRecorder()
		route.Handler().ServeHTTP(rec, req)
		require.Equal(t, tc.code, rec.Code, rec.Body.String())
		if tc.code == http.StatusForbidden {
			assert.Contains(t, rec.Body.String(), "ReservedGroupNotAllowed")
			assert.Zero(t, real.CSRs())
		}
	}
}
