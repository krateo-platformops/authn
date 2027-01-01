package basic

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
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

// A User that has never signed in, whose name the installation refuses, gets
// the answer and the audit reason of any reserved name, and nothing is minted.
//
// okf-feature: refused-usernames
func TestLoginRefusesARefusedName(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for _, tc := range []struct {
		part string
		code int
	}{{"dmi", http.StatusForbidden}, {"-ops-", http.StatusOK}} {
		srv := fakeAPIServer(t, reply{code: 200, body: userAdmin}, reply{code: 200, body: secretWith("password", "s3cret")})
		names, err := kubeconfig.NewRefusedNames(nil, []string{tc.part})
		require.NoError(t, err)
		real := realgen.NewRefusing(t, names)
		audit, records := auditlogtest.New(t)
		route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: real, Audit: audit, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
		req := httptest.NewRequest(http.MethodGet, Path, nil)
		req.SetBasicAuth("admin", "s3cret")
		rec := httptest.NewRecorder()
		auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)
		require.Equal(t, tc.code, rec.Code, rec.Body.String())
		if tc.code == http.StatusOK {
			assert.Equal(t, 1, real.CSRs())
			continue
		}
		assert.Contains(t, rec.Body.String(), "UsernameUnavailable")
		assert.NotContains(t, rec.Body.String(), "accessToken")
		assert.Zero(t, real.CSRs())
		assert.Empty(t, real.Stored())
		auditlogtest.OnlyDenied(t, records, "authn.login.basic", "name_reserved")
	}
}
