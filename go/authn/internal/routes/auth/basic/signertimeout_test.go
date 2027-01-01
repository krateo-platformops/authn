package basic

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	certv1 "k8s.io/api/certificates/v1"
	"k8s.io/client-go/rest"
)

// A signer that issues nothing in time is 503 SignerTimeout, with when to try
// again; a denied or failed CSR stays 500 IssuanceFailed. The audit record is a
// failure with the same attributes for all of them, and only the timeout's has
// an error.type.
func TestLoginWithoutACertificate(t *testing.T) {
	t.Setenv("POD_NAMESPACE", "krateo-system")
	login := func(t *testing.T, conditions ...certv1.RequestConditionType) (*httptest.ResponseRecorder, map[string]string, *logtest.Buffer) {
		srv := fakeAPIServer(t, reply{code: 200, body: userAdmin}, reply{code: 200, body: secretWith("password", "s3cret")})
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		gen := realgen.New(t).NotSigning(conditions...)
		recorder, records := auditlogtest.New(t)
		route := Login(&rest.Config{Host: srv.URL}, LoginOptions{KubeconfigGenerator: gen, Audit: recorder, JwtDuration: time.Hour, JwtPrivateKey: key, JwtKeyID: "k"})
		req := httptest.NewRequest(http.MethodGet, Path, nil)
		req.SetBasicAuth("admin", "s3cret")
		req, logs := logtest.Request(req)
		rec := httptest.NewRecorder()
		auditlog.Middleware(route.Handler()).ServeHTTP(rec, req)
		require.Equal(t, 1, gen.CSRs())
		assert.Empty(t, gen.Stored())

		r := auditlogtest.Only(t, records)
		assert.Equal(t, audit.OutcomeFailure, auditlogtest.String(r, "krateo.audit.outcome"))
		attrs := map[string]string{}
		for _, kv := range audittest.Attributes(r) {
			if kv.Key != "session.id" && kv.Key != "krateo.request.received_time_unix_nano" { // each request's own
				attrs[string(kv.Key)] = kv.Value.String()
			}
		}
		return rec, attrs, logs
	}

	rec, timedOut, logs := login(t)
	assert.Equal(t, audit.ErrorTypeSignerTimeout, timedOut[audit.KeyErrorType])
	delete(timedOut, audit.KeyErrorType)
	configtest.AssertSignerTimeout(t, rec)
	assert.Contains(t, logs.String(), `"cause":"SignerTimeout"`)
	assert.Contains(t, logs.String(), `"reason":"waiting for the CSR's certificate: timed out"`)

	for _, cond := range []certv1.RequestConditionType{certv1.CertificateDenied, certv1.CertificateFailed} {
		rec, attrs, _ := login(t, cond)
		assert.Equal(t, http.StatusInternalServerError, rec.Code, cond)
		assert.Contains(t, rec.Body.String(), `"reason":"IssuanceFailed"`, cond)
		assert.Empty(t, rec.Header().Get("Retry-After"), cond)
		assert.Equal(t, attrs, timedOut, "%s: the audit record", cond)
	}
}
