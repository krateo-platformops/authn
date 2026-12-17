package basic

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// A User whose spec.groups hold a group under a delegation policy's prefix is
// refused at sign-in, by the real generator, with nothing minted; the same
// User without it signs in (the control).
func TestLoginRefusesTheReservedPrefix(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	for _, tc := range []struct {
		groups string
		code   int
	}{
		{`["admins","krateo:incident-analysis:tenant-a"]`, http.StatusForbidden},
		{`["admins","krateo:incident-analysis"]`, http.StatusOK},
		// The built-in reserved prefix holds with or without a policy for it.
		{`["admins","krateo:pam:ops"]`, http.StatusForbidden},
		{`["admins","krateo:pamx"]`, http.StatusOK},
	} {
		user := strings.Replace(userAdmin, `["admins"]`, tc.groups, 1)
		srv := fakeAPIServer(t, reply{code: 200, body: user}, reply{code: 200, body: secretWith("password", "s3cret")})
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		real := realgen.New(t, "krateo:incident-analysis:")
		route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: real, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
		req := httptest.NewRequest(http.MethodGet, Path, nil)
		req.SetBasicAuth("admin", "s3cret")
		rec := httptest.NewRecorder()
		route.Handler().ServeHTTP(rec, req)
		require.Equal(t, tc.code, rec.Code, rec.Body.String())
		if tc.code == http.StatusForbidden {
			assert.Contains(t, rec.Body.String(), "ReservedGroupNotAllowed")
			assert.NotContains(t, rec.Body.String(), "accessToken")
			assert.Zero(t, real.CSRs())
		}
	}
}
