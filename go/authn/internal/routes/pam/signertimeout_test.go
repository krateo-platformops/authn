package pam

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/answerby"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/issuance/issuancetest"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	certv1 "k8s.io/api/certificates/v1"
)

// No certificate in time: the person may try again, and the record of the failed
// exchange says so (error.type). A denied CSR stays 500 exchange_failed, and
// neither its record nor a success's has an error.type.
func TestExchangeSignerTimeout(t *testing.T) {
	counts := issuancetest.Install(t, zerolog.Nop())
	exchange := func(f *fixture, wait time.Duration) (*httptest.ResponseRecorder, *logtest.Buffer) {
		req := httptest.NewRequest(http.MethodPost, Path, strings.NewReader(url.Values{"grant": {grantName}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Authorization", "Bearer "+f.fresh())
		req, logs := logtest.Request(req)
		rec := httptest.NewRecorder()
		answerby.Handler(auditlog.Middleware(f.route), answerby.Reserve+wait, answerby.Public).ServeHTTP(rec, req)
		f.rec.Wait()
		return rec, logs
	}

	f := newFixture(t, grantObj(nil))
	configtest.NotSigning(f.kube)
	rec, logs := exchange(f, time.Second)
	configtest.AssertSignerTimeout(t, rec)
	logtest.NoIdentity(t, logs)
	r := auditlogtest.Only(t, f.audits)
	assert.Equal(t, audit.OutcomeFailure, auditlogtest.String(r, "krateo.audit.outcome"))
	assert.Empty(t, auditlogtest.String(r, audit.KeyDenialReason))
	assert.Equal(t, audit.ErrorTypeSignerTimeout, auditlogtest.String(r, audit.KeyErrorType))
	assert.EqualValues(t, 1, counts()["authn.certificate.wait.timed_out public"])

	f = newFixture(t, grantObj(nil))
	configtest.NotSigning(f.kube, certv1.CertificateDenied)
	rec, _ = exchange(f, 10*time.Second)
	assert.Equal(t, http.StatusInternalServerError, rec.Code)
	assert.Empty(t, auditlogtest.String(auditlogtest.Only(t, f.audits), audit.KeyErrorType))
	assert.Contains(t, rec.Body.String(), string(CauseExchangeFailed))
	assert.Empty(t, rec.Header().Get("Retry-After"))

	f = newFixture(t, grantObj(nil))
	rec, _ = exchange(f, 10*time.Second)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Empty(t, auditlogtest.String(auditlogtest.Only(t, f.audits), audit.KeyErrorType))
	assert.EqualValues(t, 1, counts()["authn.certificate.issued public"])
	assert.EqualValues(t, 1, counts()["authn.certificate.wait.timed_out public"])
}
