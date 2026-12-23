package config

import (
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// A credential is stripped while exact naming is off, and exact naming is
// switched on later: the person still signs in, under a name that is its own
// legacy one (alice) and under one that isn't (john.doe, as LDAP issues it). Without the username
// on the stripped Secret nothing would prove whose it is.
func TestAStrippedPersonSignsInAfterExactNamingIsSwitchedOn(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, tc := range []struct {
		strategy         storage.Strategy
		username, legacy string
	}{
		{storage.StrategyOIDC, "alice", "alice-clientconfig"},
		{storage.StrategyLDAP, "john.doe", "johndoe-clientconfig"},
	} {
		t.Run(tc.username, func(t *testing.T) {
			u := person(tc.username, tc.strategy)
			sec := ownedBy(t, tc.legacy, tc.username, map[string]string{
				storage.StrategyAnnotation: string(tc.strategy),
				storage.ClaimAnnotation:    storage.EncodeClaim(tc.strategy, u.GetSubject().Issuer, u.GetSubject().ID),
			})
			delete(sec.Annotations, storage.UsernameAnnotation)
			sec.Namespace = "krateo-system"
			stripped := storage.StripCredential(sec, time.Now())
			require.False(t, storage.HasCredential(stripped))
			assert.True(t, endpoints.OwnsSecret(stripped, tc.username), "the stripped Secret still says whose it is")

			secrets := map[string]*corev1.Secret{tc.legacy: stripped}
			_, rc := newStoreAPI(t, secrets)
			_, err := exactGenerator(t, rc, secrets).Generate(tc.strategy, userAs(tc.username, "idp", "somebody-else"))
			assert.Equal(t, RefusalClaimed, RefusalOf(err), "the name is still held for the person: %v", err)

			_, err = exactGenerator(t, rc, secrets).Generate(tc.strategy, u)
			require.NoError(t, err)
		})
	}
}

// What says whose a Secret is is never rewritten, and never guessed.
func TestTheStripNeverChangesOrGuessesTheUsername(t *testing.T) {
	other := ownedBy(t, "alice-clientconfig", "alice", map[string]string{storage.UsernameAnnotation: "bob"})
	assert.Equal(t, "bob", storage.StripCredential(other, time.Now()).Annotations[storage.UsernameAnnotation])

	unreadable := ownedBy(t, "alice-clientconfig", "alice", nil)
	unreadable.Data[storage.ClientCertLabel] = []byte("no certificate")
	assert.NotContains(t, storage.StripCredential(unreadable, time.Now()).Annotations, storage.UsernameAnnotation)
}
