package serviceaccount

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

// A ServiceAccount mapping is the administrator's: it may carry kubeadm: and a
// bare name under requireFullPath, but never a name the list reserves.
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
		{"exact", `"groups":["krateo:cdc","viewers"]`, []string{"viewers"}, false, http.StatusForbidden},
		{"exact with a slash, listed with it", `"groups":["/viewers"]`, []string{"/viewers"}, false, http.StatusForbidden},
		{"a full-path group, a bare entry", `"groups":["/viewers"]`, []string{"viewers"}, false, http.StatusOK},
		{"prefix", `"groups":["ops:team"]`, []string{"ops:"}, false, http.StatusForbidden},
		{"another letter case", `"groups":["Viewers"]`, []string{"viewers"}, false, http.StatusOK},
		{"contains it", `"groups":["xviewers"]`, []string{"viewers"}, false, http.StatusOK},
		{"kubeadm: from a mapping", `"groups":["kubeadm:cluster-admins"]`, nil, false, http.StatusOK},
		{"kubeadm: listed", `"groups":["kubeadm:cluster-admins"]`, []string{"kubeadm:"}, false, http.StatusForbidden},
		{"a bare name with requireFullPath", `"groups":["krateo:cdc"]`, nil, true, http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mapping := strings.Replace(mappingCdc, `"groups":["krateo:cdc"]`, tc.groups, 1)
			srv := fakeAPIServer(t, apiReplies{tokenReviewCode: 200, tokenReview: reviewOK, mappingsCode: 200, mappings: mappingList(mapping)})
			defer srv.Close()
			key, err := rsa.GenerateKey(rand.Reader, 2048)
			require.NoError(t, err)
			names, err := kubeconfig.NewGroupNames(tc.reserved, tc.fullPath)
			require.NoError(t, err)
			real := realgen.NewWith(t, names)
			audit, records := auditlogtest.New(t)
			route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: real, Audit: audit, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
			req := httptest.NewRequest(http.MethodPost, Path, nil)
			req.Header.Set("Authorization", "Bearer projected-sa-token")
			rec := httptest.NewRecorder()
			auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			if tc.code == http.StatusOK {
				assert.Equal(t, 1, real.CSRs())
				return
			}
			assert.Contains(t, rec.Body.String(), "GroupNameNotAllowed")
			assert.Zero(t, real.CSRs())
			assert.Empty(t, real.Stored())
			auditlogtest.OnlyDenied(t, records, "authn.login.serviceaccount", "reserved_group")
		})
	}
}
