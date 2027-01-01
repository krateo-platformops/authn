package delegate

import (
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	certv1 "k8s.io/api/certificates/v1"
)

// A delegated credential whose certificate isn't issued in time: the service is
// told when to try again, and both records say failure, with no denial reason.
// Only the credential's record has an error.type: authn.delegate is no action
// that asks for a certificate. A denied CSR's and a success's have none.
func TestSignerTimeout(t *testing.T) {
	k := newKeys(t)

	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	h, records := k.withGenerator(t, rc, everyoneSignedIn{}, realgen.New(t).NotSigning())
	configtest.AssertSignerTimeout(t, exchange(h, "projected-sa-token", form(token(t, k.current, "current", time.Hour, nil))))
	for _, action := range []string{auditlog.ActionDelegate, auditlog.ActionDelegateCredential} {
		r := auditlogtest.OnlyAction(t, records, action)
		assert.Equal(t, "failure", auditlogtest.String(r, "krateo.audit.outcome"), action)
		assert.Empty(t, auditlogtest.String(r, "krateo.audit.denial_reason"), action)
	}
	assert.Equal(t, audit.ErrorTypeSignerTimeout, credentialErrorType(t, records))
	assert.Empty(t, auditlogtest.String(auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate), audit.KeyErrorType))

	// A policy's namespace-scoped grant.
	rc, _ = apiserver(t, mapping(""))
	h, records = k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), realgen.New(t, "krateo:incident-analysis:").NotSigning())
	configtest.AssertSignerTimeout(t, exchange(h, "projected-sa-token", scopedForm("incident-analysis", "tenant-a")))
	assert.Equal(t, audit.ErrorTypeSignerTimeout, credentialErrorType(t, records))

	// Any other failure, and a success, of both ways.
	for _, tc := range []struct {
		code       int
		conditions []certv1.RequestConditionType
	}{
		{http.StatusInternalServerError, []certv1.RequestConditionType{certv1.CertificateDenied}},
		{http.StatusOK, nil},
	} {
		gen := func(prefixes ...string) *realgen.Gen {
			g := realgen.New(t, prefixes...)
			if tc.conditions != nil {
				g.NotSigning(tc.conditions...)
			}
			return g
		}
		rc, _ = apiserver(t, mapping(`{"allowed":true}`))
		h, records = k.withGenerator(t, rc, everyoneSignedIn{}, gen())
		rec := exchange(h, "projected-sa-token", form(token(t, k.current, "current", time.Hour, nil)))
		require.Equal(t, tc.code, rec.Code, rec.Body.String())
		assert.Empty(t, credentialErrorType(t, records))

		rc, _ = apiserver(t, mapping(""))
		h, records = k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), gen("krateo:incident-analysis:"))
		rec = exchange(h, "projected-sa-token", scopedForm("incident-analysis", "tenant-a"))
		require.Equal(t, tc.code, rec.Code, rec.Body.String())
		assert.Empty(t, credentialErrorType(t, records))
	}
}

func credentialErrorType(t *testing.T, records *audittest.Recorder) string {
	t.Helper()
	return auditlogtest.String(auditlogtest.OnlyAction(t, records, auditlog.ActionDelegateCredential), audit.KeyErrorType)
}
