package pam

import (
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A break-glass token doesn't say which account signed in, even when the step-up
// token it was exchanged from does.
func TestABreakGlassTokenDoesNotSayWhichAccount(t *testing.T) {
	f := newFixture(t, grantObj(nil))
	in, err := jwtutil.CreateToken(jwtutil.CreateTokenOptions{Username: requester, Groups: []string{userinfo.HumanGroup, userinfo.StepUpGroup(2)},
		Duration: 10 * time.Minute, KeyID: kid, PrivateKey: f.key, Principal: jwtutil.PrincipalHuman, AuthTime: time.Now().Add(-time.Minute),
		AccountHash: jwtutil.NewAccountHash("https://idp.example", "1")})
	require.NoError(t, err)
	require.Contains(t, claimsOf(t, in), "account_hash")
	res := f.exchange(in, grantName)
	require.Equal(t, http.StatusOK, res.code, res.body)
	assert.NotContains(t, claimsOf(t, res.body["access_token"].(string)), "account_hash")
}
