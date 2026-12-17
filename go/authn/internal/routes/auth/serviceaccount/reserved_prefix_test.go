package serviceaccount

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

// A ServiceAccount mapping whose spec.groups hold a group under a delegation
// prefix can't sign in; one without can.
func TestLoginRefusesTheReservedPrefix(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	for _, tc := range []struct {
		groups string
		code   int
	}{
		{`"groups":["krateo:cdc","krateo:incident-analysis:tenant-a"]`, http.StatusForbidden},
		{`"groups":["krateo:cdc"]`, http.StatusOK},
		{`"groups":["krateo:cdc","krateo:pam:ops"]`, http.StatusForbidden}, // built-in reserved prefix
		{`"groups":["krateo:cdc","krateo:pamx"]`, http.StatusOK},
	} {
		mapping := strings.Replace(mappingCdc, `"groups":["krateo:cdc"]`, tc.groups, 1)
		srv := fakeAPIServer(t, apiReplies{tokenReviewCode: 200, tokenReview: reviewOK, mappingsCode: 200, mappings: mappingList(mapping)})
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		real := realgen.New(t, "krateo:incident-analysis:")
		route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: real, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
		req := httptest.NewRequest(http.MethodPost, Path, nil)
		req.Header.Set("Authorization", "Bearer projected-sa-token")
		rec := httptest.NewRecorder()
		route.Handler().ServeHTTP(rec, req)
		require.Equal(t, tc.code, rec.Code, rec.Body.String())
		if tc.code == http.StatusForbidden {
			assert.Contains(t, rec.Body.String(), "ReservedGroupNotAllowed")
			assert.Zero(t, real.CSRs())
		}
		srv.Close()
	}
}
