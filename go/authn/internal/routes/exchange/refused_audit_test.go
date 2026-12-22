package exchange

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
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

// canary stands for anything a caller sent: here, the whole bearer.
const canary = "zz-canary-sent-zz"

var gap = audittest.AllowIncomplete(audit.KeyUserName, audit.KeyActorClass)

func (f *fixture) post(bearer string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, Path+"?x="+canary, strings.NewReader(url.Values{"audience": {aud}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.RemoteAddr = "10.0.0.9:51234"
	rec := httptest.NewRecorder()
	auditlog.Middleware(f.route).ServeHTTP(rec, req)
	f.wait()
	return rec
}

func TestRefusedTokensAreRecordedWithTheirVerdict(t *testing.T) {
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	for _, tc := range []struct {
		name, reason string
		bearer       func(f *fixture) string
	}{
		{"junk", audit.DenialReasonSubjectTokenInvalid, func(*fixture) string { return canary }},
		{"another key's", audit.DenialReasonSubjectTokenInvalid, func(f *fixture) string {
			return f.token(tokenOpts{groups: stepUpGroups, authAgo: time.Minute, key: other})
		}},
		{"expired", audit.DenialReasonSubjectTokenExpired, func(f *fixture) string {
			// Signed by authn's key, expired an hour ago (CreateToken refuses a
			// negative duration, so the claims are built here).
			tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"username": person,
				"exp": time.Now().Add(-time.Hour).Unix(), "iat": time.Now().Add(-2 * time.Hour).Unix()})
			tok.Header["kid"] = kid
			signed, err := tok.SignedString(f.key)
			require.NoError(t, err)
			return signed
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, nil)
			bearer := tc.bearer(f)
			res := f.post(bearer)
			require.Equal(t, http.StatusUnauthorized, res.Code)
			recs := f.audits.Records()
			require.Len(t, recs, 1)
			audittest.AssertConformant(t, audit.WriterRequest, recs[0], gap)
			assert.Equal(t, tc.reason, auditlogtest.String(recs[0], audit.KeyDenialReason))
			assert.Equal(t, auditlog.ActionTokenExchange, auditlogtest.String(recs[0], "krateo.action"))
			assert.Equal(t, "/exchange", auditlogtest.String(recs[0], audit.KeyURLPath))
			assert.Equal(t, "/exchange", auditlogtest.String(recs[0], audit.KeyRequestURI), "no query")
			for _, kv := range audittest.Attributes(recs[0]) {
				assert.NotContains(t, kv.Value.Emit(), canary, string(kv.Key))
				assert.NotContains(t, kv.Value.Emit(), bearer, string(kv.Key))
			}
			assert.NotContains(t, fmt.Sprint(recs[0].Body()), canary)
		})
	}
}

// The same answer as before the record existed: status, body, headers.
func TestRefusedTokenAnswerIsTheSameWithTheAuditOff(t *testing.T) {
	on := newFixture(t, nil)
	off := newFixture(t, func(o *Options) { o.Audit = nil })
	a, b := on.post("not-a-token"), off.post("not-a-token")
	assert.Equal(t, b.Code, a.Code)
	assert.Equal(t, b.Header(), a.Header())
	assert.Equal(t, b.Body.String(), a.Body.String())
}

func TestRefusedTokenSurvivesTheCallersDisconnect(t *testing.T) {
	f := newFixture(t, nil)
	req := httptest.NewRequest(http.MethodPost, Path, strings.NewReader("audience="+aud))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Authorization", "Bearer junk")
	ctx, cancel := context.WithCancel(req.Context())
	cancel()
	auditlog.Middleware(f.route).ServeHTTP(httptest.NewRecorder(), req.WithContext(ctx))
	f.wait()
	assert.Len(t, f.audits.Records(), 1)
}

// A verified requester's refusals are the requester's own records, never a
// refused sign-in, and a missing bearer or a bad body records nothing of this.
func TestRefusedSignInIsNotWrittenForAKnownRequesterOrAMalformedRequest(t *testing.T) {
	f := newFixture(t, nil)
	res := f.do("", "application/x-www-form-urlencoded", "audience="+aud) // no bearer: malformed
	require.Equal(t, http.StatusUnauthorized, res.code)
	assert.Zero(t, f.count())
	f.do(f.fresh(), "application/x-www-form-urlencoded", "audience=nope")
	rec := f.rec()
	assert.Equal(t, audit.DenialReasonAudienceNotAllowed, auditlogtest.String(rec, audit.KeyDenialReason))
	assert.Equal(t, person, auditlogtest.String(rec, "user.name"))
}
