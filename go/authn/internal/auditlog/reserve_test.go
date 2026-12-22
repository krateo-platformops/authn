package auditlog

import (
	"errors"
	"fmt"
	"testing"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/stretchr/testify/assert"
)

// Each refusal of a reserve or a release has the schema's denial reason that
// fits it; a release of a name an account has signed in under is name_in_use.
func TestReservationDenialOf(t *testing.T) {
	refused := func(why config.Refusal, err error) error { return config.Refused(why, err) }
	for _, tc := range []struct {
		name string
		err  error
		want ReservationDenial
	}{
		{"none", nil, ""},
		{"a failure", errors.New("apiserver down"), ""},
		{"reserved", refused(config.RefusalReserved, errors.New("x")), audit.DenialReasonNameReserved},
		{"not issued", refused(config.RefusalNotIssued, errors.New("x")), audit.DenialReasonNameNotIssued},
		{"claimed", refused(config.RefusalClaimed, errors.New("x")), audit.DenialReasonNameClaimed},
		{"held legacy", refused(config.RefusalHeldLegacy, errors.New("x")), audit.DenialReasonNameHeldLegacy},
		{"provisioned", refused(config.RefusalProvisioned, errors.New("x")), audit.DenialReasonNameProvisioned},
		{"bound", refused(config.RefusalBound, errors.New("x")), audit.DenialReasonNameBound},
		{"in use", fmt.Errorf("wrapped: %w", refused(config.RefusalClaimed, config.ErrInUse)), audit.DenialReasonNameInUse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ReservationDenialOf(tc.err))
		})
	}
}
