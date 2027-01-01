package auditlog

import (
	"errors"
	"fmt"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/jwtutil"
	"github.com/stretchr/testify/assert"
)

// The record of an issuance that got no certificate in time says so in
// error.type (authn#328), on every action audit lists for it that authn writes.
// Any other failure, a denial and a success have none.
func TestOnlyASignerTimeoutHasAnErrorType(t *testing.T) {
	timeout := status.SignerTimedOut(errors.New("waiting for the CSR's certificate: timed out"))
	for _, action := range audit.SignerTimeoutActions() {
		for _, tc := range []struct {
			name    string
			err     error
			outcome string // the exchange's: PAMExchangeRecord takes it from the route
			want    string
		}{
			{"timed out", timeout, audit.OutcomeFailure, audit.ErrorTypeSignerTimeout},
			{"timed out, wrapped", fmt.Errorf("minting the credential: %w", timeout), audit.OutcomeFailure, audit.ErrorTypeSignerTimeout},
			{"another failure", status.Failed(status.CauseIssuanceFailed, errors.New("denied")), audit.OutcomeFailure, ""},
			{"a denial", refusal(), audit.OutcomeDenied, ""},
			{"a success", nil, audit.OutcomeSuccess, ""},
		} {
			t.Run(action+", "+tc.name, func(t *testing.T) {
				r, rec := newRecorder(t)
				if action == ActionPAMExchange {
					r.PAMExchange(get("/x"), PAMExchangeRecord{Requester: "alice", Grant: "g", Outcome: tc.outcome, Cause: "grant_expired", ApprovedBy: "bob", Err: tc.err})
				} else {
					r.Issuance(get("/x"), action, alice(), jwtutil.PrincipalHuman, created(), tc.err)
				}
				got := rec.Only(t)
				audittest.AssertConformant(t, audit.WriterRequest, got)
				v, ok := attr(t, audittest.Attributes(got), audit.KeyErrorType)
				assert.Equal(t, tc.want != "", ok)
				assert.Equal(t, tc.want, v.AsString())
				v, _ = attr(t, audittest.Attributes(got), "krateo.audit.outcome")
				assert.Equal(t, tc.outcome, v.AsString())
			})
		}
	}
}
