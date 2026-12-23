package storage

import (
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const blockedMark = "2026-12-23T09:00:00Z"

// The first write under the exact name takes the limits of the person's legacy
// Secret: it is refused when the request is older than its valid-after, and
// otherwise carries valid-after and the block.
func TestFirstExactWriteTakesTheLegacySecretsLimits(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	va := t0.Format(time.RFC3339)
	legacy := withValidAfter(sessionSecret(t, "johndoe-clientconfig", userX, claimC), va)
	legacy.Annotations[BlockedAnnotation] = blockedMark

	api, rc := newSecretsAPI(t, legacy)
	nfo := nfoFor(t, StrategyOIDC, userX, claimC)
	nfo.Arrived = t0.Add(-time.Second)
	_, err := NewStore(rc, exactNaming).Put(userX, nfo)
	require.ErrorIs(t, err, ErrSessionEnded)
	assert.Empty(t, api.written, "nothing is stored, under either name")

	nfo.Arrived = t0
	w, err := NewStore(rc, exactNaming).Put(userX, nfo)
	require.NoError(t, err)
	require.NotEqual(t, "johndoe-clientconfig", w.Name, "the exact name")
	got, ok := storedValidAfter(api, w.Name)
	assert.True(t, ok)
	assert.Equal(t, va, got)
	assert.True(t, w.Blocked, "and the block, so the sign-in takes it back")
}

// With a Secret under each name, the later limit counts, whichever has it.
func TestTheLaterLimitOfBothSecretsIsKept(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	early, late := t0.Format(time.RFC3339), t0.Add(time.Minute).Format(time.RFC3339)
	exactName := exactNaming.SessionName(userX)
	for name, tc := range map[string]struct{ exact, legacy string }{"legacy later": {early, late}, "exact later": {late, early}} {
		for _, stepUp := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				api, rc := newSecretsAPI(t,
					withValidAfter(sessionSecret(t, exactName, userX, claimC), tc.exact),
					withValidAfter(sessionSecret(t, "johndoe-clientconfig", userX, claimC), tc.legacy))
				nfo := nfoFor(t, StrategyOIDC, userX, claimC)
				nfo.StepUp = stepUp
				nfo.Arrived = t0.Add(30 * time.Second) // between the two
				_, err := NewStore(rc, exactNaming).Put(userX, nfo)
				require.ErrorIs(t, err, ErrSessionEnded)

				nfo.Arrived = t0.Add(time.Minute)
				w, err := NewStore(rc, exactNaming).Put(userX, nfo)
				require.NoError(t, err)
				got, _ := storedValidAfter(api, w.Name)
				assert.Equal(t, late, got)
			})
		}
	}
}

// The legacy Secret of another person (johndoe, john.doe's lossy namesake) sets
// no limit for john.doe.
func TestAnotherPersonsLegacySecretSetsNoLimit(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	other := withValidAfter(sessionSecret(t, "johndoe-clientconfig", userY, `["oidc","t","other"]`), t0.Add(time.Hour).Format(time.RFC3339))
	api, rc := newSecretsAPI(t, other)
	nfo := nfoFor(t, StrategyOIDC, userX, claimC)
	nfo.Arrived = t0
	w, err := NewStore(rc, exactNaming).Put(userX, nfo)
	require.NoError(t, err)
	_, ok := storedValidAfter(api, w.Name)
	assert.False(t, ok)
}

// authn#276: two sign-ins of one person at the same moment both succeed, the
// first ones and repeated ones, with either naming.
func TestTwoSimultaneousSignInsBothSucceed(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for name, naming := range map[string]Naming{"legacy": {}, "exact": exactNaming} {
		t.Run(name, func(t *testing.T) {
			_, rc := newSecretsAPI(t)
			a, b := nfoFor(t, StrategyOIDC, userY, claimC), nfoFor(t, StrategyOIDC, userY, claimC)
			for round := 0; round < 50; round++ {
				var wg sync.WaitGroup
				errs := make([]error, 2)
				start := make(chan struct{})
				for i, nfo := range []*AuthInfo{a, b} {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-start
						_, errs[i] = NewStore(rc, naming).Put(userY, nfo)
					}()
				}
				close(start)
				wg.Wait()
				require.NoError(t, errs[0], "round %d", round)
				require.NoError(t, errs[1], "round %d", round)
			}
		})
	}
}

// The same, forced: another sign-in writes between this one's read and its
// update. The update is a conflict, and is read and sent again.
func TestASignInThatLosesTheRaceIsRepeated(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newSecretsAPI(t, sessionSecret(t, "johndoe-clientconfig", userY, claimC))
	raced := false
	api.afterGet = func(a *secretsAPI) {
		if raced {
			return
		}
		raced = true
		sec := a.stored["johndoe-clientconfig"]
		sec.ResourceVersion += "other"
		a.stored["johndoe-clientconfig"] = sec
	}
	w, err := NewStore(rc, exactNaming).Put(userY, nfoFor(t, StrategyOIDC, userY, claimC))
	require.NoError(t, err)
	assert.True(t, raced)
	assert.Equal(t, 200, w.StatusCode)
	_, ok := api.stored["johndoe-clientconfig"].Annotations[endpoints.ValidAfterAnnotation]
	assert.False(t, ok, "no limit appears from nowhere")
}
