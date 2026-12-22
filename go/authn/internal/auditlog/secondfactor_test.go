package auditlog

import (
	"strings"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The methods the config package maps are the audit library's closed set, and
// only three of them prove a second factor, as the library says.
func TestSecondFactorMethodsAreTheLibrarys(t *testing.T) {
	assert.ElementsMatch(t, audit.AuthenticationMethods(), config.Methods)
	assert.Equal(t, audit.AuthenticationMethodPassword, config.MethodPassword)
	assert.Equal(t, audit.AuthenticationMethodOTP, config.MethodOTP)
	assert.Equal(t, audit.AuthenticationMethodSecurityKey, config.MethodSecurityKey)
	assert.Equal(t, audit.AuthenticationMethodExternalIDP, config.MethodExternalIDP)
	assert.Equal(t, audit.AuthenticationMethodExternalSecondFactor, config.MethodExternalSecondFactor)
}

// An OIDC sign-in's methods come from its mapping and reach the record, on a
// success, a step-up and a refusal; an unknown value never does.
func TestMethodsFromTheMappingReachTheRecord(t *testing.T) {
	m, err := config.NewSecondFactorMapping("", []config.MethodMapping{
		{Value: "pwd", Method: "password"}, {Value: "otp", Method: "otp"}, {Value: "pop", Method: "security_key"}})
	require.NoError(t, err)
	claims := map[string]any{"amr": []any{"pwd", "otp", "otp", "canary-method"}}
	issued := created()
	issued.Methods = m.Read(claims).Methods()

	for _, action := range []string{LoginAction(storage.StrategyOIDC), ActionStepUp} {
		t.Run(action+" succeeded", func(t *testing.T) {
			r, rec := newRecorder(t)
			r.Issuance(get("/x"), action, alice(), jwtutil.PrincipalHuman, issued, nil)
			got := rec.Only(t)
			audittest.AssertConformant(t, audit.WriterRequest, got)
			assert.Equal(t, `["password","otp"]`, str(t, got, audit.KeyAuthenticationMethods))
			nothingTyped(t, got)
		})
	}
	t.Run("a refusal states them too, and the reason", func(t *testing.T) {
		r, rec := newRecorder(t)
		unproven := created()
		unproven.Methods = m.Read(map[string]any{"amr": []any{"pwd"}}).Methods()
		err := config.Refused(config.RefusalInsufficientAssurance, status.Refused(status.CauseSecondFactorRequired, assert.AnError))
		r.Issuance(get("/x"), LoginAction(storage.StrategyOIDC), alice(), jwtutil.PrincipalHuman, unproven, err)
		got := rec.Only(t)
		audittest.AssertConformant(t, audit.WriterRequest, got)
		assert.Equal(t, audit.OutcomeDenied, str(t, got, audit.KeyOutcome))
		assert.Equal(t, audit.DenialReasonInsufficientAssurance, str(t, got, audit.KeyDenialReason))
		assert.Equal(t, `["password"]`, str(t, got, audit.KeyAuthenticationMethods))
	})
	t.Run("nothing the mapping knows: left out", func(t *testing.T) {
		r, rec := newRecorder(t)
		r.Issuance(get("/x"), LoginAction(storage.StrategyOIDC), alice(), jwtutil.PrincipalHuman, created(), nil)
		got := rec.Only(t)
		audittest.AssertConformant(t, audit.WriterRequest, got)
		assert.False(t, has(t, got, audit.KeyAuthenticationMethods))
	})
}

// A sign-in by a method that can't prove a second factor is recorded with
// sign_in_method_not_allowed; the password logins carry password with it.
func TestSignInMethodNotAllowedIsRecorded(t *testing.T) {
	err := config.Refused(config.RefusalSignInMethodNotAllowed, status.Refused(status.CauseSignInMethodNotAllowed, assert.AnError))
	for action, wantPassword := range map[string]bool{
		LoginAction(storage.StrategyBasic): true, LoginAction(storage.StrategyLDAP): true,
		LoginAction(storage.StrategyOAuth): false, LoginAction(storage.StrategyOIDC): false, ActionStepUp: false,
	} {
		t.Run(action, func(t *testing.T) {
			r, rec := newRecorder(t)
			r.Issuance(get("/x"), action, alice(), jwtutil.PrincipalHuman, wouldUpdate(), err)
			got := rec.Only(t)
			audittest.AssertConformant(t, audit.WriterRequest, got)
			assert.Equal(t, audit.DenialReasonSignInMethodNotAllowed, str(t, got, audit.KeyDenialReason))
			assert.Equal(t, audit.OutcomeDenied, str(t, got, audit.KeyOutcome))
			assert.Equal(t, wantPassword, has(t, got, audit.KeyAuthenticationMethods))
			if wantPassword {
				assert.Equal(t, "password", strings.Trim(str(t, got, audit.KeyAuthenticationMethods), `["]`))
			}
		})
	}
}

// /delegate records the second-factor refusals under a reason a delegation may
// carry: sign_in_method_not_allowed is a sign-in's.
func TestDelegationRecordsTheSecondFactorUnderInsufficientAssurance(t *testing.T) {
	assert.Equal(t, DelegationDenial(audit.DenialReasonInsufficientAssurance), DelegationRefusal(config.RefusalInsufficientAssurance))
	assert.Equal(t, DelegationDenial(audit.DenialReasonInsufficientAssurance), DelegationRefusal(config.RefusalSignInMethodNotAllowed))
	assert.Equal(t, DelegationDenial(audit.DenialReasonGroupNotAllowed), DelegationRefusal(config.RefusalGroupNotAllowed), "the others are unchanged")
}
