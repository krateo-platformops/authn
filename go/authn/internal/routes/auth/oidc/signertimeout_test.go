package oidc

import (
	"net/http"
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

// The sign-in and the step-up say when to try again when no certificate is
// issued in time, and their records say why they failed. A denied CSR's record
// and a success's have no error.type.
func TestSignerTimeout(t *testing.T) {
	claims := map[string]any{"acr": "gold", "auth_time": float64(time.Now().Add(-time.Minute).Unix())}
	for _, tc := range []struct {
		name      string
		gen       func() *realgen.Gen
		code      int
		errorType string
	}{
		{"timed out", func() *realgen.Gen { return realgen.New(t).NotSigning() }, http.StatusServiceUnavailable, audit.ErrorTypeSignerTimeout},
		{"denied CSR", func() *realgen.Gen { return realgen.New(t).NotSigning(certv1.CertificateDenied) }, http.StatusInternalServerError, ""},
		{"issued", func() *realgen.Gen { return realgen.New(t) }, http.StatusOK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, records := loginRequestWith(t, oidcEnv(t, "", nil), tc.gen())
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			if tc.code == http.StatusServiceUnavailable {
				configtest.AssertSignerTimeout(t, rec)
			}
			r := auditlogtest.OnlyAction(t, records, auditlog.LoginAction(storage.StrategyOIDC))
			assert.Equal(t, tc.errorType, auditlogtest.String(r, audit.KeyErrorType))

			gen := &stepUpGenerator{real: tc.gen()}
			rec = stepUpRequest(t, stepUpEnv(t, stepUpGold, claims), gen)
			require.Equal(t, tc.code, rec.Code, rec.Body.String())
			if tc.code == http.StatusServiceUnavailable {
				configtest.AssertSignerTimeout(t, rec)
			}
			r = auditlogtest.OnlyAction(t, gen.records, auditlog.ActionStepUp)
			assert.Equal(t, tc.errorType, auditlogtest.String(r, audit.KeyErrorType))
		})
	}
}
