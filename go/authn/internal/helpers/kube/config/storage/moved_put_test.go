package storage

import (
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The name moved to another identity while a sign-in of the former one was under
// way, on a replica whose clock is ahead of the limit: the claim on the legacy
// Secret refuses the first write under the exact name, and a step-up's.
func TestPutRefusesWhenTheLegacySecretIsAnotherIdentitys(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, stepUp := range []bool{false, true} {
		moved := withValidAfter(sessionSecret(t, "johndoe-clientconfig", userX, claimOther), t0.Format(time.RFC3339))
		api, rc := newSecretsAPI(t, moved)
		nfo := nfoFor(t, StrategyOIDC, userX, claimC)
		nfo.StepUp, nfo.Arrived = stepUp, t0.Add(time.Minute)
		w, err := NewStore(rc, exactNaming).Put(userX, nfo)
		require.ErrorIs(t, err, ErrClaimedByAnother)
		assert.Equal(t, "create", w.Verb)
		assert.Empty(t, api.writes(), "nothing was sent")

		// The identity that has the name now is let in.
		nfo.Claim = claimOther
		_, err = NewStore(rc, exactNaming).Put(userX, nfo)
		require.NoError(t, err)
	}
	// The same with an exact Secret there: the legacy one still counts.
	api, rc := newSecretsAPI(t, sessionSecret(t, "john.doe-clientconfig", userX, claimC), sessionSecret(t, "johndoe-clientconfig", userX, claimOther))
	_, err := NewStore(rc, exactNaming).Put(userX, nfoFor(t, StrategyOIDC, userX, claimC))
	require.ErrorIs(t, err, ErrClaimedByAnother)
	assert.Empty(t, api.writes())
}
