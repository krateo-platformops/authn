package oauth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// canary is what a caller sent: the authorization code and the PKCE verifier.
const canary = "zz-canary-sent-zz"

// refusedOAuth runs one login whose token endpoint answers tokenCode/tokenBody.
func refusedOAuth(t *testing.T, tokenCode int, tokenBody string) (*httptest.ResponseRecorder, *audittest.Recorder) {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			w.WriteHeader(tokenCode)
			_, _ = io.WriteString(w, tokenBody)
		case "/apis/oauth.authn.krateo.io/v1alpha1/namespaces/krateo-system/oauthconfigs/gh":
			fmt.Fprintf(w, `{"apiVersion":"oauth.authn.krateo.io/v1alpha1","kind":"OAuthConfig","metadata":{"name":"gh","namespace":"krateo-system"},
				"spec":{"clientID":"portal","clientSecretRef":{"name":"gh","namespace":"krateo-system","key":"clientSecret"},
				"authURL":"%[1]s/auth","tokenURL":"%[1]s/token","redirectURL":"https://portal.example/auth","scopes":["user"]}}`, srv.URL)
		case "/api/v1/namespaces/krateo-system/secrets/gh":
			fmt.Fprintf(w, `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"gh","namespace":"krateo-system"},"data":{"clientSecret":%q}}`,
				base64.StdEncoding.EncodeToString([]byte("s3cret")))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	rec, records := auditlogtest.New(t)
	route := Login(t.Context(), &rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: &fakeGenerator{}, Audit: rec,
		JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
	req := httptest.NewRequest(http.MethodGet, Path+"?name=gh", nil)
	req.Header.Set("X-Auth-Code", canary)
	req.Header.Set("X-Code-Verifier", canary)
	out := httptest.NewRecorder()
	auditlog.Middleware(route.Handler()).ServeHTTP(out, req)
	rec.Wait()
	return out, records
}

func TestRefusedCodeIsRecorded(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		body string
	}{
		{"RFC 6749", 400, `{"error":"invalid_grant","error_description":"` + canary + `"}`},
		{"GitHub answers 200", 200, `{"error":"bad_verification_code"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, records := refusedOAuth(t, tc.code, tc.body)
			require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
			got := auditlogtest.Only(t, records)
			assert.Equal(t, "authn.login.oauth", auditlogtest.String(got, "krateo.action"))
			assert.Equal(t, audit.DenialReasonCodeRejected, auditlogtest.String(got, audit.KeyDenialReason))
			assert.Empty(t, auditlogtest.String(got, audit.KeyUserName))
			assert.Empty(t, auditlogtest.String(got, audit.KeyAffectedUser))
			assert.Equal(t, "/oauth/login?name=gh", auditlogtest.String(got, audit.KeyRequestURI))
			for _, kv := range audittest.Attributes(got) {
				assert.NotContains(t, kv.Value.Emit(), canary, string(kv.Key))
			}
		})
	}
}

// The provider's failure, or its refusal of authn's own client, is not a
// refused sign-in.
func TestProviderFailureIsNoRefusedSignIn(t *testing.T) {
	for _, tc := range []struct {
		code int
		body string
	}{{401, `{"error":"invalid_client"}`}, {502, `boom`}} {
		rec, records := refusedOAuth(t, tc.code, tc.body)
		assert.Equal(t, http.StatusInternalServerError, rec.Code)
		assert.Empty(t, records.Records())
	}
}
