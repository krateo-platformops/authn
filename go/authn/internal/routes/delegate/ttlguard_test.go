package delegate

import (
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// authn#215: a subject token 2 s past its exp is inside plumbing's 5 s
// validation leeway, so it verifies. It must be refused before any credential
// is issued: 401 SubjectTokenInvalid, nothing written, recorded as denied.
func TestSubjectPastExpInsideLeewayIssuesNothing(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	gen := &fakeGenerator{}
	h, records := k.withGenerator(t, rc, everyoneSignedIn{}, gen)

	rec := exchange(h, "projected-sa-token", form(token(t, k.current, "current", -2*time.Second, nil)))
	require.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "SubjectTokenInvalid")
	assert.NotContains(t, rec.Body.String(), "access_token")

	_, n := gen.only()
	assert.Zero(t, n, "no credential was issued")
	for _, r := range records.Records() {
		assert.NotEqual(t, auditlog.ActionDelegateCredential, auditlogtest.String(r, "krateo.action"), "no credential write was recorded")
	}
	d := auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate)
	assert.Equal(t, audit.OutcomeDenied, auditlogtest.String(d, "krateo.audit.outcome"))
	assert.Equal(t, "subject_token_expired", auditlogtest.String(d, "krateo.audit.denial_reason"))
}

// Control: a subject token with 30 s left is exchanged, and the token is
// issued, ending no later than the subject's.
func TestSubjectWithLifeLeftIsExchanged(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	gen := &fakeGenerator{}
	h, _ := k.withGenerator(t, rc, everyoneSignedIn{}, gen)

	rec := exchange(h, "projected-sa-token", form(token(t, k.current, "current", 30*time.Second, nil)))
	out, _ := issued(t, k, rec)
	assert.LessOrEqual(t, out.ExpiresIn, int64(30))
	assert.Greater(t, out.ExpiresIn, int64(0))
	call, n := gen.only()
	require.Equal(t, 1, n)
	assert.LessOrEqual(t, call.ttl, 30*time.Second)
}

// A signer that grants a credential no life left: the credential was issued
// and is recorded, but no token is minted for it (500 IssuanceFailed, recorded
// as a failure).
func TestCredentialWithNoLifeMintsNoToken(t *testing.T) {
	k := newKeys(t)
	rc, _ := apiserver(t, mapping(`{"allowed":true}`))
	gen := &fakeGenerator{grant: -time.Minute}
	h, records := k.withGenerator(t, rc, everyoneSignedIn{}, gen)

	rec := exchange(h, "projected-sa-token", form(token(t, k.current, "current", time.Hour, nil)))
	require.Equal(t, http.StatusInternalServerError, rec.Code, rec.Body.String())
	assert.Contains(t, rec.Body.String(), "IssuanceFailed")
	assert.NotContains(t, rec.Body.String(), "access_token")
	_, n := gen.only()
	assert.Equal(t, 1, n, "the credential was issued")
	d := auditlogtest.OnlyAction(t, records, auditlog.ActionDelegate)
	assert.Equal(t, audit.OutcomeFailure, auditlogtest.String(d, "krateo.audit.outcome"))
}
