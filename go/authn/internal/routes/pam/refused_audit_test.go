package pam

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// canary stands for the whole bearer a caller sent.
const canary = "zz-canary-sent-zz"

// A token that does not verify is a refused sign-in of no known caller, and
// the record carries nothing of the token; a verified requester's refusals stay
// the requester's own (authn#254).
func TestRefusedTokensAreRecorded(t *testing.T) {
	expired := func(f *fixture) string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"username": "someone",
			"exp": time.Now().Add(-time.Hour).Unix(), "iat": time.Now().Add(-2 * time.Hour).Unix()})
		tok.Header["kid"] = "test-key"
		signed, err := tok.SignedString(f.key)
		require.NoError(t, err)
		return signed
	}
	for _, tc := range []struct {
		name, reason string
		bearer       func(f *fixture) string
	}{
		{"junk", audit.DenialReasonSubjectTokenInvalid, func(*fixture) string { return canary }},
		{"another key's", audit.DenialReasonSubjectTokenInvalid, func(*fixture) string { return newFixture(t, nil).fresh() }},
		{"expired", audit.DenialReasonSubjectTokenExpired, expired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, grantObj(nil))
			bearer := tc.bearer(f)
			res := f.exchange(bearer, grantName)
			require.Equal(t, http.StatusUnauthorized, res.code, res.body)
			recs := f.audits.Records()
			require.Len(t, recs, 1)
			audittest.AssertConformant(t, audit.WriterRequest, recs[0], audittest.AllowIncomplete(audit.KeyUserName, audit.KeyActorClass))
			assert.Equal(t, auditlog.ActionPAMExchange, auditlogtest.String(recs[0], "krateo.action"))
			assert.Equal(t, tc.reason, auditlogtest.String(recs[0], audit.KeyDenialReason))
			assert.Equal(t, "/pam/exchange", auditlogtest.String(recs[0], audit.KeyURLPath))
			assert.Empty(t, auditlogtest.String(recs[0], audit.KeyObjectName), "no grant is named: the caller is unknown")
			for _, kv := range audittest.Attributes(recs[0]) {
				assert.NotContains(t, kv.Value.Emit(), canary, string(kv.Key))
				assert.NotContains(t, kv.Value.Emit(), grantName, string(kv.Key))
				assert.NotContains(t, kv.Value.Emit(), bearer, string(kv.Key))
			}
			assert.NotContains(t, fmt.Sprint(recs[0].Body()), canary)
		})
	}
}

func TestNoTokenIsNoRefusedSignIn(t *testing.T) {
	f := newFixture(t, grantObj(nil))
	res := f.exchange("", grantName)
	require.Equal(t, http.StatusUnauthorized, res.code)
	assert.Empty(t, f.audits.Records(), "a missing bearer is a malformed request")
}
