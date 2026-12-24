package storage

import (
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// clockAt fixes the clock of the issued-at annotation.
func clockAt(t *testing.T, at time.Time) {
	t.Helper()
	old := now
	now = func() time.Time { return at }
	t.Cleanup(func() { now = old })
}

func TestIssuedAtIsRFC3339WholeSecondsUTC(t *testing.T) {
	clockAt(t, time.Date(2026, 12, 23, 10, 0, 5, 987654321, time.FixedZone("x", 3600)))
	assert.Equal(t, "2026-12-23T09:00:05Z", IssuedAt())
}

// Every credential Secret authn writes says when the credential it holds was
// issued: the session one and the step-up one alike.
func TestPutStampsWhenTheCredentialWasIssued(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	clockAt(t, time.Date(2026, 12, 23, 10, 0, 5, 700, time.UTC))
	for name, stepUp := range map[string]bool{"session": false, "step-up": true} {
		for _, exact := range []bool{false, true} {
			api, rc := newSecretsAPI(t)
			nfo := nfoFor(t, StrategyOIDC, "alice", claimC)
			nfo.StepUp = stepUp
			naming := Naming{}
			if exact {
				naming = exactNaming
			}
			_, err := NewStore(rc, naming).Put("alice", nfo)
			require.NoError(t, err, name)
			require.Len(t, api.written, 1)
			assert.Equal(t, "2026-12-23T10:00:05Z", api.written[0].Annotations[IssuedAtAnnotation], name)
		}
	}
}

// A new credential replaces the stamp; a delegated one that is kept (never
// shortened) leaves the stored credential's stamp, so it always says when the
// credential that is stored was issued.
func TestIssuedAtFollowsTheStoredCredential(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newSecretsAPI(t)
	st := Default(rc)

	clockAt(t, time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC))
	_, err := st.Put("alice", delegatedFor(t, time.Hour))
	require.NoError(t, err)
	assert.Equal(t, "2026-12-23T10:00:00Z", api.stored[aliceDelegated].Annotations[IssuedAtAnnotation])

	clockAt(t, time.Date(2026, 12, 23, 10, 5, 0, 0, time.UTC))
	short, err := st.Put("alice", delegatedFor(t, 10*time.Minute))
	require.NoError(t, err)
	require.Equal(t, "kept", short.Verb)
	assert.Equal(t, "2026-12-23T10:00:00Z", api.stored[aliceDelegated].Annotations[IssuedAtAnnotation], "the kept credential's stamp")

	clockAt(t, time.Date(2026, 12, 23, 10, 10, 0, 0, time.UTC))
	longer, err := st.Put("alice", delegatedFor(t, 2*time.Hour))
	require.NoError(t, err)
	require.Equal(t, "update", longer.Verb)
	assert.Equal(t, "2026-12-23T10:10:00Z", api.stored[aliceDelegated].Annotations[IssuedAtAnnotation], "the replacing credential's stamp")
}

// The stamp is not authorization content: a write that changes only it is no
// change an audit record is owed for.
func TestIssuedAtIsNotAuthorizationContent(t *testing.T) {
	assert.NotContains(t, ContentKeys().Annotations, IssuedAtAnnotation)
}

// A sign-in learns when the person signed in the time before. A step-up, whose
// credential has a Secret of its own, is no sign-in.
func TestPutSaysWhenThePersonSignedInBefore(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, naming := range []Naming{{}, exactNaming} {
		_, rc := newSecretsAPI(t)
		st := NewStore(rc, naming)
		first := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
		put := func(at time.Time, strategy Strategy, stepUp bool) time.Time {
			clockAt(t, at)
			nfo := nfoFor(t, strategy, "alice", claimC)
			nfo.StepUp = stepUp
			w, err := st.Put("alice", nfo)
			require.NoError(t, err)
			return w.PreviousLogin
		}
		assert.Zero(t, put(first, StrategyOIDC, false), "a first sign-in")
		assert.Zero(t, put(first.Add(time.Minute), StrategyOIDC, true))
		assert.Zero(t, put(first.Add(2*time.Minute), StrategyOIDC, true), "a second step-up")
		assert.Equal(t, first, put(first.Add(time.Hour), StrategyOIDC, false), "the step-ups don't count")
		assert.Equal(t, first.Add(time.Hour), put(first.Add(2*time.Hour), StrategyOIDC, false))
	}
}

func TestPreviousLoginIsThisPersonsOwn(t *testing.T) {
	sec := func(ann map[string]string) *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Annotations: ann}}
	}
	at := map[string]string{StrategyAnnotation: "oidc", IssuedAtAnnotation: "2026-12-23T10:00:00Z"}
	assert.Equal(t, time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC), previousLogin(sec(at), StrategyOIDC))
	assert.Zero(t, previousLogin(sec(at), StrategyLDAP), "the name moved to another identity")
	assert.Zero(t, previousLogin(sec(map[string]string{StrategyAnnotation: "oidc"}), StrategyOIDC), "reserved, or written before the annotation")
	assert.Zero(t, previousLogin(sec(map[string]string{StrategyAnnotation: "oidc", IssuedAtAnnotation: "soon"}), StrategyOIDC))
}
