package serviceaccount

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	certv1 "k8s.io/api/certificates/v1"
	"k8s.io/client-go/rest"
)

// A service whose certificate isn't issued in time is told when to try again,
// and the record says why the login failed. A denied CSR's record and a
// success's have no error.type.
func TestLoginSignerTimeout(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	srv := fakeAPIServer(t, apiReplies{tokenReviewCode: 200, tokenReview: reviewOK, mappingsCode: 200, mappings: mappingList(mappingCdc)})
	defer srv.Close()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	login := func(gen *realgen.Gen) (*httptest.ResponseRecorder, string) {
		recorder, records := auditlogtest.New(t)
		route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, Audit: recorder, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
		req := httptest.NewRequest(http.MethodPost, Path, nil)
		req.Header.Set("Authorization", "Bearer projected-sa-token")
		rec := httptest.NewRecorder()
		auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)
		r := auditlogtest.OnlyAction(t, records, auditlog.LoginAction(storage.StrategyServiceAccount))
		return rec, auditlogtest.String(r, audit.KeyErrorType)
	}

	rec, errorType := login(realgen.New(t).NotSigning())
	configtest.AssertSignerTimeout(t, rec)
	assert.Equal(t, audit.ErrorTypeSignerTimeout, errorType)

	rec, errorType = login(realgen.New(t).NotSigning(certv1.CertificateDenied))
	assert.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Empty(t, errorType)

	rec, errorType = login(realgen.New(t))
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Empty(t, errorType)
}
