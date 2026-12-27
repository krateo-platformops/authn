package token

import (
	"net/http"
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
	certv1 "k8s.io/api/certificates/v1"
)

// No certificate in time is 503 with when to try again, in RFC 6749's format,
// which has no place for the cause. A denied CSR stays 500 server_error.
func TestTokenSignerTimeout(t *testing.T) {
	r := newRig(t)
	r.gen.real = realgen.New(t).NotSigning()
	rec := r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, "5", rec.Header().Get("Retry-After"))
	assert.JSONEq(t, `{"error":"temporarily_unavailable","error_description":"no certificate was issued in time, try again"}`, rec.Body.String())

	r.gen.real = realgen.New(t).NotSigning(certv1.CertificateDenied)
	rec = r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, "server_error", oauthErr(t, rec))
	assert.Empty(t, rec.Header().Get("Retry-After"))
}
