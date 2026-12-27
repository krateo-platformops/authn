package delegate

import (
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/stretchr/testify/assert"
)

// A delegated credential whose certificate isn't issued in time: the service is
// told when to try again, and both records say failure, with no denial reason.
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

	// A policy's namespace-scoped grant.
	rc, _ = apiserver(t, mapping(""))
	h, _ = k.scopedRoute(t, rc, scopedPolicies, clusterWith("tenant-a"), realgen.New(t, "krateo:incident-analysis:").NotSigning())
	configtest.AssertSignerTimeout(t, exchange(h, "projected-sa-token", scopedForm("incident-analysis", "tenant-a")))
}
