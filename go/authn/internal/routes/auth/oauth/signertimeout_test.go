package oauth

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
)

// No certificate in time: the person may try again, and the record says why the
// login failed. A denied CSR's record and a success's have no error.type.
func TestLoginSignerTimeout(t *testing.T) {
	base, rc := signInServer(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	login := func(gen *realgen.Gen) (*httptest.ResponseRecorder, string) {
		recorder, records := auditlogtest.New(t)
		route := Login(base, rc, LoginOptions{KubeconfigGenerator: gen, Audit: recorder, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
		req := httptest.NewRequest(http.MethodGet, Path+"?name=gh", nil)
		req.Header.Set("X-Auth-Code", "code")
		rec := httptest.NewRecorder()
		auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)
		r := auditlogtest.OnlyAction(t, records, auditlog.LoginAction(storage.StrategyOAuth))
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
