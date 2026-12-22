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
// fits it; a release the name refuses (a session, another's claim, a lost
// race) is name_claimed until the library has a reason of its own.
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
		{"in use", fmt.Errorf("wrapped: %w", refused(config.RefusalClaimed, config.ErrInUse)), audit.DenialReasonNameClaimed},
		{"not yours", refused(config.RefusalClaimed, config.ErrNotYours), audit.DenialReasonNameClaimed},
		{"changed", refused(config.RefusalClaimed, config.ErrChanged), audit.DenialReasonNameClaimed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ReservationDenialOf(tc.err))
		})
	}
}
