package delegate

import (
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/helpers/kube"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

const allowed = `{"allowed":true}`

// expOf is the exp of a token authn issued.
func (x *reuseRoute) expOf(t *testing.T, tok string) time.Time {
	t.Helper()
	claims, err := jwtutil.ValidateClaimsWithKeySource(keySet{"current": &x.k.current.PublicKey}, tok)
	require.NoError(t, err)
	require.NotNil(t, claims.ExpiresAt)
	return claims.ExpiresAt.Time
}

// certEnd is the end of the certificate stored for nfo's token.
func (x *reuseRoute) certEnd(t *testing.T, nfo jwtutil.UserInfo) time.Time {
	t.Helper()
	sec, ok := x.api.read(endpoints.DelegatedSecretName(nfo.Username, nfo.Act.Sub, nfo.Groups))
	require.True(t, ok)
	crt, err := kube.ParseCertificateBase64(string(sec.Data[storage.ClientCertLabel]))
	require.NoError(t, err)
	return crt.NotAfter
}

// The stored certificate has 10 minutes left and the token would live 15: with
// the setting, the token ends with the certificate, to the second, and its exp
// and expires_in say so. Off, the exchange gets a new certificate.
func TestATokenEndsWithTheStoredCredential(t *testing.T) {
	x := newReuseRouteWith(t, allowed, 5*time.Minute)
	x.exchange(t, 5*time.Minute)
	require.Len(t, *x.csrs, 1)

	start := time.Now()
	out, nfo := x.exchange(t, time.Hour)
	assert.Len(t, *x.csrs, 1, "no certificate was requested")
	exp := x.expOf(t, out.AccessToken)
	assert.True(t, exp.Equal(x.certEnd(t, nfo)), "the token ends with the certificate")
	assert.False(t, start.Add(time.Duration(out.ExpiresIn)*time.Second).After(exp), "expires_in is no more than the token's rest")
	assert.InDelta(t, time.Until(exp).Seconds(), out.ExpiresIn, 2)
	assert.InDelta(t, 600, out.ExpiresIn, 5)
	x.assertHeld(t, out, nfo)
	assert.Equal(t, []string{audit.OutcomeSuccess, audit.OutcomeSuccess}, x.outcomes(auditlog.ActionDelegate))
	assert.Len(t, x.outcomes(auditlog.ActionDelegateCredential), 1, "nothing was issued the second time")

	// The token exchanged on, through the same service: it ends no later.
	next, _ := issued(t, x.k, exchange(x.h, "projected-sa-token", form(out.AccessToken)))
	assert.False(t, x.expOf(t, next.AccessToken).After(exp))
	assert.Len(t, *x.csrs, 1)

	off := newReuseRoute(t)
	off.exchange(t, 5*time.Minute)
	out, nfo = off.exchange(t, time.Hour)
	assert.Len(t, *off.csrs, 2)
	assert.InDelta(t, DefaultTTL.Seconds(), out.ExpiresIn, 2)
	off.assertHeld(t, out, nfo)
}

// With less left than the setting asks for, the exchange is as without it: a new
// certificate, and a token of full length.
func TestTooLittleLeftGetsANewCertificate(t *testing.T) {
	x := newReuseRouteWith(t, allowed, 11*time.Minute)
	x.exchange(t, 5*time.Minute) // a certificate of 10 minutes
	out, nfo := x.exchange(t, time.Hour)
	assert.Len(t, *x.csrs, 2)
	assert.InDelta(t, DefaultTTL.Seconds(), out.ExpiresIn, 2)
	x.assertHeld(t, out, nfo)
}

// Other groups are another credential, which the stored one never stands in for.
func TestChangedGroupsGetTheirOwnCertificate(t *testing.T) {
	x := newReuseRouteWith(t, allowed, 5*time.Minute)
	x.exchange(t, 5*time.Minute)
	out, nfo := issued(t, x.k, exchange(x.h, "projected-sa-token",
		form(mint(t, "alice", []string{"ops"}, x.k.current, "current", time.Hour, nil, jwtutil.PrincipalHuman))))
	assert.Len(t, *x.csrs, 2)
	assert.InDelta(t, DefaultTTL.Seconds(), out.ExpiresIn, 2)
	x.assertHeld(t, out, nfo)
}

// The person's sign-in is ended between the read of the stored credential and
// the signing: no token, as for one the credential covers.
func TestASignInEndedWhileATokenWouldEndWithTheCredential(t *testing.T) {
	x := newReuseRouteWith(t, allowed, 5*time.Minute)
	x.exchange(t, 5*time.Minute)
	x.gen.meanwhile = func() { x.alice.validAfter = time.Now().Add(2 * time.Second).UTC().Format(time.RFC3339) }
	rec := exchange(x.h, "projected-sa-token", form(token(t, x.k.current, "current", time.Hour, nil)))
	assert.Equal(t, http.StatusUnauthorized, rec.Code, rec.Body.String())
	assert.Equal(t, string(status.CauseSessionEnded), cause(t, rec))
	assert.NotContains(t, rec.Body.String(), "access_token")
	assert.Equal(t, 1, x.discarded)
	assert.Len(t, *x.csrs, 1, "control: the stored credential was the one used")
}

// Only the stored credential was ended: the exchange gets another one, and with
// it a token of full length.
func TestAnEndedCredentialIsNotOneATokenEndsWith(t *testing.T) {
	x := newReuseRouteWith(t, allowed, 5*time.Minute)
	x.exchange(t, 5*time.Minute)
	x.change(t, func(sec *corev1.Secret) {
		sec.Annotations[storage.IssuedAtAnnotation] = time.Now().Add(-2 * time.Minute).UTC().Format(time.RFC3339)
	})
	x.gen.meanwhile = func() { x.alice.validAfter = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339) }
	out, nfo := x.exchange(t, time.Hour)
	assert.Len(t, *x.csrs, 2)
	assert.InDelta(t, DefaultTTL.Seconds(), out.ExpiresIn, 2)
	x.assertHeld(t, out, nfo)
}

// Signing that takes longer than a second would give a token that ends after its
// credential: it is not answered. A token without a credential has no such end.
func TestATokenSignedTooLateIsNotAnswered(t *testing.T) {
	slow := func(o jwtutil.CreateTokenOptions) (string, error) {
		time.Sleep(1100 * time.Millisecond)
		return jwtutil.CreateToken(o)
	}
	x := newReuseRouteWith(t, allowed, 5*time.Minute)
	x.exchange(t, 5*time.Minute)
	x.route.createToken = slow
	rec := exchange(x.h, "projected-sa-token", form(token(t, x.k.current, "current", time.Hour, nil)))
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
	assert.Equal(t, "2", rec.Header().Get("Retry-After"))
	assert.Equal(t, string(status.CauseIssuanceFailed), cause(t, rec))
	assert.NotContains(t, rec.Body.String(), "access_token")
	assert.Equal(t, []string{audit.OutcomeSuccess, audit.OutcomeFailure}, x.outcomes(auditlog.ActionDelegate))

	x = newReuseRouteWith(t, tokenOnly, 5*time.Minute)
	x.route.createToken = slow
	out, _ := issued(t, x.k, exchange(x.h, "projected-sa-token",
		formFor(token(t, x.k.current, "current", time.Hour, nil), "events.krateo-system")))
	assert.InDelta(t, DefaultTTL.Seconds(), out.ExpiresIn, 2)
	assert.Empty(t, *x.csrs)
}

// Whole seconds: an exp is rounded down, as a certificate's end is.
func TestOutlives(t *testing.T) {
	end := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for name, tc := range map[string]struct {
		signed time.Time
		want   bool
	}{
		"to the second":           {end.Add(-time.Minute), false},
		"rounded down to its end": {end.Add(-time.Minute + 999*time.Millisecond), false},
		"a second later":          {end.Add(-time.Minute + time.Second), true},
		"earlier":                 {end.Add(-time.Hour), false},
	} {
		assert.Equal(t, tc.want, outlives(tc.signed, time.Minute, end), name)
	}
}

func TestParseReuseMinRemaining(t *testing.T) {
	for s, want := range map[string]time.Duration{"": 0, "1m": time.Minute, "60s": time.Minute, "5m": 5 * time.Minute, "14m59s": 15*time.Minute - time.Second} {
		got, err := ParseReuseMinRemaining(s)
		require.NoError(t, err, s)
		assert.Equal(t, want, got, s)
	}
	for _, s := range []string{"0", "0s", "59s", "15m", "1h", "-5m", "5", "five", " "} {
		got, err := ParseReuseMinRemaining(s)
		assert.ErrorContains(t, err, "delegation.reuseMinRemaining", s)
		assert.Zero(t, got, s)
	}
}
