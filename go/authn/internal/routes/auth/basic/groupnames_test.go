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

// A User whose spec.groups hold a name the installation reserves is refused at
// sign-in, whatever the list's entry (exact, prefix) and a leading slash;
// kubeadm: is the administrator's to give a basic User unless the list names it,
// and requireFullPath never applies to one.
//
// okf-feature: reserved-group-names
func TestLoginRefusesAReservedGroupName(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	for _, tc := range []struct {
		name     string
		groups   string
		reserved []string
		fullPath bool
		code     int
	}{
		{"exact", `["admins","viewers"]`, []string{"viewers", "ops:"}, false, http.StatusForbidden},
		{"exact with a slash, listed with it", `["/viewers"]`, []string{"/viewers"}, false, http.StatusForbidden},
		{"a full-path group, a bare entry", `["/viewers"]`, []string{"viewers"}, false, http.StatusOK},
		{"prefix", `["ops:team"]`, []string{"viewers", "ops:"}, false, http.StatusForbidden},
		{"another letter case", `["Viewers","OPS:team"]`, []string{"viewers", "ops:"}, false, http.StatusOK},
		{"contains it", `["xviewers","/t/ops:x"]`, []string{"viewers", "ops:"}, false, http.StatusOK},
		{"kubeadm: from a User", `["kubeadm:cluster-admins"]`, nil, false, http.StatusOK},
		{"kubeadm: listed", `["kubeadm:cluster-admins"]`, []string{"kubeadm:"}, false, http.StatusForbidden},
		{"a bare name with requireFullPath", `["admins"]`, nil, true, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := strings.Replace(userAdmin, `["admins"]`, tc.groups, 1)
			srv := fakeAPIServer(t, reply{code: 200, body: user}, reply{code: 200, body: secretWith("password", "s3cret")})
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			names, err := kubeconfig.NewGroupNames(tc.reserved, tc.fullPath)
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
			assert.Contains(t, rec.Body.String(), "GroupNameNotAllowed")
			assert.NotContains(t, rec.Body.String(), "accessToken")
			assert.NotContains(t, rec.Body.String(), "viewers")
			assert.Zero(t, real.CSRs(), "no certificate was minted")
			assert.Empty(t, real.Stored(), "no credential Secret was written")
			auditlogtest.OnlyDenied(t, records, "authn.login.basic", "reserved_group")
		})
	}
}
