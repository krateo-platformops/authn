package basic

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// A listed group (or one below it) is refused at sign-in by the real generator
// with SignInMethodNotAllowed: this method can't prove a second factor. Nothing
// is minted, stored or answered, and one denied record says
// sign_in_method_not_allowed. A longer name, another form of the name, and an
// installation with no list are signed in as ever.
//
// okf-feature: second-factor
func TestLoginRefusesAListedGroupWithoutASecondFactor(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	for _, tc := range []struct {
		name     string
		groups   string
		reserved []string
		fullPath bool
		code     int
	}{
		{"listed, with another group", `["admins","viewers"]`, []string{"admins"}, false, http.StatusForbidden},
		{"below the entry", `["admins/ops"]`, []string{"admins"}, false, http.StatusForbidden},
		{"a longer name", `["admins2"]`, []string{"admins"}, false, http.StatusOK},
		{"a full-path group, a bare entry", `["/admins"]`, []string{"admins"}, false, http.StatusOK},
		{"no list", `["admins"]`, nil, false, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := strings.Replace(userAdmin, `["admins"]`, tc.groups, 1)
			srv := fakeAPIServer(t, reply{code: 200, body: user}, reply{code: 200, body: secretWith("password", "s3cret")})
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			names, err := kubeconfig.GroupNames{}.WithSecondFactor(tc.reserved)
			require.NoError(t, err)
			real := realgen.NewWith(t, names)
			audit, records := auditlogtest.New(t)
			route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: real, Audit: audit, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
			req := httptest.NewRequest(http.MethodGet, Path, nil)
			req.SetBasicAuth("admin", "s3cret")
			rec := httptest.NewRecorder()
			auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			if tc.code == http.StatusOK {
				assert.Equal(t, 1, real.CSRs())
				return
			}
			assert.Contains(t, rec.Body.String(), "SignInMethodNotAllowed")
			assert.NotContains(t, rec.Body.String(), "accessToken")
			assert.NotContains(t, rec.Body.String(), "admins2")
			assert.Zero(t, real.CSRs(), "no certificate was minted")
			assert.Empty(t, real.Stored(), "no credential Secret was written")
			auditlogtest.OnlyDenied(t, records, "authn.login.basic", "sign_in_method_not_allowed")
		})
	}
}
