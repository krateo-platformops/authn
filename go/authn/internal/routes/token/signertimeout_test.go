package token

import (
	"net/http"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	certv1 "k8s.io/api/certificates/v1"
)

// No certificate in time is 503 with when to try again, in RFC 6749's format,
// which has no place for the cause; the record has it. A denied CSR stays 500
// server_error, and neither its record nor a success's has an error.type.
func TestTokenSignerTimeout(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system") // where the record finds the Secret
	recorder, records := auditlogtest.New(t)
	r := newRigWith(t, func(o *Options) { o.Audit = recorder })
	r.handler = auditlog.Middleware(r.handler) // as the server does: the record takes the request from it
	// errorType is the error.type of the latest login record.
	errorType := func(want int) string {
		all := records.Records()
		require.Len(t, all, want)
		last := all[want-1]
		audittest.AssertConformant(t, audit.WriterRequest, last)
		assert.Equal(t, auditlog.LoginAction(storage.StrategyServiceAccount), auditlogtest.String(last, "krateo.action"))
		return auditlogtest.String(last, audit.KeyErrorType)
	}
	r.gen.real = realgen.New(t).NotSigning()
	rec := r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, "5", rec.Header().Get("Retry-After"))
	assert.JSONEq(t, `{"error":"temporarily_unavailable","error_description":"no certificate was issued in time, try again"}`, rec.Body.String())
	assert.Equal(t, audit.ErrorTypeSignerTimeout, errorType(1))

	r.gen.real = realgen.New(t).NotSigning(certv1.CertificateDenied)
	rec = r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Equal(t, "server_error", oauthErr(t, rec))
	assert.Empty(t, rec.Header().Get("Retry-After"))
	assert.Empty(t, errorType(2))

	r.gen.real = realgen.New(t)
	rec = r.post(grant(), basicHeader("ci-pipeline", goodSecret))
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Empty(t, errorType(3))
}
