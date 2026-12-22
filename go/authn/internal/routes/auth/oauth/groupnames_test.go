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
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/restaction"
	xcontext "github.com/krateo-platformops/plumbing/context"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// The groups a RESTAction answers are checked after it has added them: a
// reserved name, a kubeadm: group and, with requireFullPath, a bare name are
// refused with nothing minted, stored, or answered, and one denied record.
func TestLoginRefusesAReservedGroupName(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	for _, tc := range []struct {
		name     string
		answer   string
		reserved []string
		fullPath bool
		code     int
	}{
		{"exact", `["devs","viewers"]`, []string{"viewers", "ops:"}, false, http.StatusForbidden},
		{"exact with a slash, listed with it", `["/viewers"]`, []string{"/viewers"}, false, http.StatusForbidden},
		{"a full-path group, a bare entry", `["/viewers"]`, []string{"viewers"}, false, http.StatusOK},
		{"prefix", `["ops:team"]`, []string{"ops:"}, false, http.StatusForbidden},
		{"another letter case", `["Viewers"]`, []string{"viewers"}, false, http.StatusOK},
		{"contains it", `["xviewers"]`, []string{"viewers"}, false, http.StatusOK},
		{"kubeadm:", `["kubeadm:cluster-admins"]`, nil, false, http.StatusForbidden},
		{"a bare name with requireFullPath", `["devs"]`, nil, true, http.StatusForbidden},
		{"a full path with requireFullPath", `["/devs"]`, nil, true, http.StatusOK},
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
					http.NotFound(w, r)
				}
			}))
			t.Cleanup(srv.Close)

			base := xcontext.BuildContext(context.Background(), xcontext.WithAccessToken("authn-token"))
			base = context.WithValue(base, restaction.RestActionContextKey("snowplowURL"), snowplow.URL)
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			names, err := kubeconfig.NewGroupNames(tc.reserved, tc.fullPath)
			require.NoError(t, err)
			real := realgen.NewWith(t, names)
			audit, records := auditlogtest.New(t)
			route := Login(base, &rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: real, Audit: audit, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
			req := httptest.NewRequest(http.MethodGet, Path+"?name=gh", nil)
			req.Header.Set("X-Auth-Code", "code")
			rec := httptest.NewRecorder()
			auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			if tc.code == http.StatusOK {
				assert.Equal(t, 1, real.CSRs())
				return
			}
			assert.Contains(t, rec.Body.String(), "GroupNameNotAllowed")
			assert.NotContains(t, rec.Body.String(), "accessToken")
			assert.Zero(t, real.CSRs())
			assert.Empty(t, real.Stored())
			auditlogtest.OnlyDenied(t, records, "authn.login.oauth", "reserved_group")
		})
	}
}
