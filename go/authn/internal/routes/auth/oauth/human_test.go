package oauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/internal/helpers/restaction"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	xcontext "github.com/krateo-platformops/plumbing/context"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// An OAuth sign-in is a person's: its session credential carries the marker
// in the certificate's groups and in the token's, once, whether or not the
// RESTAction's answer asserts it.
func TestLoginMarksThePersonHuman(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	for _, tc := range []struct {
		name   string
		answer string
		want   []string
	}{
		{"plain", `["devs"]`, []string{"devs", userinfo.HumanGroup}},
		{"no groups", `[]`, []string{userinfo.HumanGroup}},
		{"the RESTAction asserts the marker", `["devs","krateo:principal:human"]`, []string{"devs", userinfo.HumanGroup}},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
					t.Errorf("unexpected call: %s %s", r.Method, r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)

			base := xcontext.BuildContext(context.Background(), xcontext.WithAccessToken("authn-token"))
			base = context.WithValue(base, restaction.RestActionContextKey("snowplowURL"), snowplow.URL)
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			gen := &fakeGenerator{}
			route := Login(base, &rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})

			req := httptest.NewRequest(http.MethodGet, Path+"?name=gh", nil)
			req.Header.Set("X-Auth-Code", "code")
			rec := httptest.NewRecorder()
			route.Handler().ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

			assert.Equal(t, tc.want, gen.info.GetGroups(), "the certificate's groups")

			var out struct {
				AccessToken string `json:"accessToken"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &out))
			claims := jwt.MapClaims{}
			_, _, err = jwt.NewParser().ParseUnverified(out.AccessToken, claims)
			require.NoError(t, err)
			want := make([]any, 0, len(tc.want))
			for _, g := range tc.want {
				want = append(want, g)
			}
			assert.Equal(t, want, claims["groups"], "the token's groups are the certificate's")
		})
	}
}
