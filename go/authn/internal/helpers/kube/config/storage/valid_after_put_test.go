package storage

import (
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

var t0 = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

func withValidAfter(sec corev1.Secret, v string) corev1.Secret {
	ann := map[string]string{}
	for k, val := range sec.Annotations {
		ann[k] = val
	}
	ann[endpoints.ValidAfterAnnotation] = v
	sec.Annotations = ann
	return sec
}

func storedValidAfter(api *secretsAPI, name string) (string, bool) {
	api.mu.Lock()
	defer api.mu.Unlock()
	v, ok := api.stored[name].Annotations[endpoints.ValidAfterAnnotation]
	return v, ok
}

// valid-after is kept at every sign-in: the update that replaces the credential
// carries the stored one (authn#260), with legacy and exact naming alike.
func TestPutKeepsValidAfter(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	va := t0.Format(time.RFC3339)
	for name, store := range map[string]struct {
		naming Naming
		secret string
	}{"legacy": {Naming{}, "johndoe-clientconfig"}, "exact": {exactNaming, "johndoe-clientconfig"}} {
		t.Run(name, func(t *testing.T) {
			sec := withValidAfter(sessionSecret(t, store.secret, userY, claimC), va)
			if store.naming.Exact {
				sec.Annotations[UsernameAnnotation] = userY
			}
			api, rc := newSecretsAPI(t, sec)
			nfo := nfoFor(t, StrategyOIDC, userY, claimC)
			nfo.Arrived = t0 // at valid-after: counts
			_, err := NewStore(rc, store.naming).Put(userY, nfo)
			require.NoError(t, err)
			got, ok := storedValidAfter(api, store.secret)
			assert.True(t, ok, "valid-after survives the rewrite")
			assert.Equal(t, va, got)
		})
	}
}

// A sign-in that arrived before valid-after stores nothing: it read the
// person's groups before it was ended.
func TestPutRefusesARequestOlderThanValidAfter(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	sec := withValidAfter(sessionSecret(t, "johndoe-clientconfig", userY, claimC), t0.Format(time.RFC3339))
	api, rc := newSecretsAPI(t, sec)
	nfo := nfoFor(t, StrategyOIDC, userY, claimC)
	nfo.Arrived = t0.Add(-time.Millisecond)
	_, err := Default(rc).Put(userY, nfo)
	require.ErrorIs(t, err, ErrSessionEnded)
	assert.Empty(t, api.writes()[1:], "nothing but the create attempt was sent")
	assert.NotContains(t, api.requests, "PUT johndoe-clientconfig")

	// Not known: the check can't tell, so it stores.
	nfo.Arrived = time.Time{}
	_, err = Default(rc).Put(userY, nfo)
	require.NoError(t, err)
}

// The conflict case: the request passed the first read, then "end" wrote
// valid-after. The update loses with a conflict, the Secret is read again, and
// the request is refused: it never stores the old groups under the new limit.
func TestPutChecksAgainAfterAConflict(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newSecretsAPI(t, sessionSecret(t, "johndoe-clientconfig", userY, claimC))
	first := true
	api.afterGet = func(a *secretsAPI) {
		if !first {
			return
		}
		first = false
		sec := a.stored["johndoe-clientconfig"]
		sec = withValidAfter(sec, t0.Format(time.RFC3339))
		sec.ResourceVersion += "e"
		a.stored["johndoe-clientconfig"] = sec
	}
	nfo := nfoFor(t, StrategyOIDC, userY, claimC)
	nfo.Arrived = t0.Add(-time.Second)
	// afterGet runs under the API's lock, which the handler already holds.
	_, err := Default(rc).Put(userY, nfo)
	require.ErrorIs(t, err, ErrSessionEnded)
	got, ok := storedValidAfter(api, "johndoe-clientconfig")
	assert.True(t, ok)
	assert.Equal(t, t0.Format(time.RFC3339), got)

	// A request that arrived at or after it, meeting the same conflict, stores
	// the new credential under the limit.
	api2, rc2 := newSecretsAPI(t, sessionSecret(t, "johndoe-clientconfig", userY, claimC))
	first2 := true
	api2.afterGet = func(a *secretsAPI) {
		if !first2 {
			return
		}
		first2 = false
		sec := withValidAfter(a.stored["johndoe-clientconfig"], t0.Format(time.RFC3339))
		sec.ResourceVersion += "e"
		a.stored["johndoe-clientconfig"] = sec
	}
	nfo2 := nfoFor(t, StrategyOIDC, userY, claimC)
	nfo2.Arrived = t0
	_, err = Default(rc2).Put(userY, nfo2)
	require.NoError(t, err)
	got, _ = storedValidAfter(api2, "johndoe-clientconfig")
	assert.Equal(t, t0.Format(time.RFC3339), got)
}

// A limit that can't be read is not "no limit": nothing is stored.
func TestPutRefusesAnUnreadableValidAfter(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	sec := withValidAfter(sessionSecret(t, "johndoe-clientconfig", userY, claimC), "yesterday")
	api, rc := newSecretsAPI(t, sec)
	_, err := Default(rc).Put(userY, nfoFor(t, StrategyOIDC, userY, claimC))
	require.ErrorIs(t, err, ErrValidAfterUnreadable)
	assert.NotContains(t, api.requests, "PUT johndoe-clientconfig")
}

// A Secret that isn't this username's (a lossy legacy name, unclaimed) is
// another person's: its valid-after is not read, and not copied.
func TestPutIgnoresValidAfterOfAnotherPersonsSecret(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	// johndoe-clientconfig holds john.doe's certificate and no claim.
	sec := withValidAfter(sessionSecret(t, "johndoe-clientconfig", userX, ""), t0.Add(time.Hour).Format(time.RFC3339))
	api, rc := newSecretsAPI(t, sec)
	nfo := nfoFor(t, StrategyOIDC, userY, "")
	nfo.Arrived = t0
	_, err := Default(rc).Put(userY, nfo)
	require.NoError(t, err, "as before: the rule of whose Secret it is is the claim's and the exact naming's")
	_, ok := storedValidAfter(api, "johndoe-clientconfig")
	assert.False(t, ok, "the other person's limit is not carried over")
}

// A step-up write copies valid-after from the session Secret, on creation and
// on update, and refuses a request older than it.
func TestStepUpPutCopiesValidAfterFromTheSession(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	va := t0.Format(time.RFC3339)
	session := withValidAfter(sessionSecret(t, "johndoe-clientconfig", userY, claimC), va)
	api, rc := newSecretsAPI(t, session)
	nfo := nfoFor(t, StrategyOIDC, userY, claimC)
	nfo.StepUp = true
	nfo.Arrived = t0
	w, err := Default(rc).Put(userY, nfo)
	require.NoError(t, err)
	got, ok := storedValidAfter(api, w.Name)
	assert.True(t, ok, "the step-up Secret carries it, created")
	assert.Equal(t, va, got)

	// Update: the session's limit moved on, the step-up's is the later.
	later := t0.Add(5 * time.Second).Format(time.RFC3339)
	api.mu.Lock()
	api.stored["johndoe-clientconfig"] = withValidAfter(api.stored["johndoe-clientconfig"], later)
	api.mu.Unlock()
	nfo.Arrived = t0.Add(5 * time.Second)
	_, err = Default(rc).Put(userY, nfo)
	require.NoError(t, err)
	got, _ = storedValidAfter(api, w.Name)
	assert.Equal(t, later, got)

	// Older than the session's limit: nothing stored.
	nfo.Arrived = t0
	_, err = Default(rc).Put(userY, nfo)
	require.ErrorIs(t, err, ErrSessionEnded)
}

// The block's annotation is kept at every write, as valid-after is, with
// legacy and exact naming, and a step-up copies it from the session Secret.
func TestPutKeepsTheBlockAnnotation(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	at := t0.Format(time.RFC3339)
	for name, naming := range map[string]Naming{"legacy": {}, "exact": exactNaming} {
		t.Run(name, func(t *testing.T) {
			sec := sessionSecret(t, "johndoe-clientconfig", userY, claimC)
			sec.Annotations[UsernameAnnotation] = userY
			sec.Annotations[BlockedAnnotation] = at
			api, rc := newSecretsAPI(t, sec)
			_, err := NewStore(rc, naming).Put(userY, nfoFor(t, StrategyOIDC, userY, claimC))
			require.NoError(t, err)
			assert.Equal(t, at, api.stored["johndoe-clientconfig"].Annotations[BlockedAnnotation])
		})
	}
	t.Run("step-up", func(t *testing.T) {
		sess := sessionSecret(t, "johndoe-clientconfig", userY, claimC)
		sess.Annotations[UsernameAnnotation] = userY
		sess.Annotations[BlockedAnnotation] = at
		api, rc := newSecretsAPI(t, sess)
		nfo := nfoFor(t, StrategyOIDC, userY, claimC)
		nfo.StepUp = true
		_, err := NewStore(rc, exactNaming).Put(userY, nfo)
		require.NoError(t, err)
		var stepUp *corev1.Secret
		for n, s := range api.stored {
			if IsStepUpSecretName(n) {
				c := s
				stepUp = &c
			}
		}
		require.NotNil(t, stepUp)
		assert.Equal(t, at, stepUp.Annotations[BlockedAnnotation])
	})
}

// A blocked reservation is not a plain one: release leaves it.
func TestABlockedReservationIsNotAPlainReservation(t *testing.T) {
	res := &corev1.Secret{}
	res.Annotations = map[string]string{ClaimAnnotation: claimC}
	assert.True(t, IsReservation(res))
	res.Annotations[BlockedAnnotation] = t0.Format(time.RFC3339)
	assert.False(t, IsReservation(res))
}
