package serviceaccount

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// A service whose certificate isn't issued in time is told when to try again.
func TestLoginSignerTimeout(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	srv := fakeAPIServer(t, apiReplies{tokenReviewCode: 200, tokenReview: reviewOK, mappingsCode: 200, mappings: mappingList(mappingCdc)})
	defer srv.Close()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: realgen.New(t).NotSigning(), JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
	req := httptest.NewRequest(http.MethodPost, Path, nil)
	req.Header.Set("Authorization", "Bearer projected-sa-token")
	rec := httptest.NewRecorder()
	route.Handler().ServeHTTP(rec, req)
	configtest.AssertSignerTimeout(t, rec)
}
