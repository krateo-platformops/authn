package config

import (
	"context"
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// A person's session Secret whose expired credential was stripped
// (credentialstrip) keeps its claim and holds no certificate. The name guard
// still decides from the claim: it admits the identity that holds it and
// refuses another, and never as name_bound, though a RoleBinding names the
// person (deleting the Secret instead would release the claim, and that very
// binding would refuse the person's own next sign-in).
func TestAStrippedClaimedSecretStillDecidesTheName(t *testing.T) {
	ctx := context.Background()
	mine := userAs("alice", "kc", "sub-alice")
	other := userAs("alice", "kc", "sub-mallory")
	claim := storage.EncodeClaim(storage.StrategyOIDC, "kc", "sub-alice")

	stripped := func() *corev1.Secret {
		return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-clientconfig", Annotations: map[string]string{
			storage.StrategyAnnotation: "oidc", storage.ClaimAnnotation: claim, storage.UsernameAnnotation: "alice",
		}}, Data: map[string][]byte{storage.CALabel: []byte("ca")}}
	}

	t.Run("exact naming", func(t *testing.T) {
		l := &namesLookup{secrets: map[string]*corev1.Secret{"alice-clientconfig": stripped()}, bound: true}
		g := &nameGuard{lookup: l, log: zerolog.Nop(), naming: exact}
		got, err := g.admit(ctx, storage.StrategyOIDC, mine)
		require.NoError(t, err, "its own claim admits it, bound or not")
		assert.Equal(t, claim, got)

		_, err = g.admit(ctx, storage.StrategyOIDC, other)
		require.Error(t, err)
		assert.Equal(t, RefusalClaimed, RefusalOf(err))
	})

	t.Run("legacy naming", func(t *testing.T) {
		l := &fakeLookup{secret: stripped(), bound: true}
		g := &nameGuard{lookup: l, log: zerolog.Nop()}
		got, err := g.admit(ctx, storage.StrategyOIDC, mine)
		require.NoError(t, err)
		assert.Equal(t, claim, got)

		_, err = g.admit(ctx, storage.StrategyOIDC, other)
		require.Error(t, err)
		assert.Equal(t, RefusalClaimed, RefusalOf(err))
	})

	t.Run("the name stays taken for /usernames/check", func(t *testing.T) {
		for _, tc := range []struct {
			naming storage.Naming
			lookup NameLookup
		}{
			{exact, &namesLookup{secrets: map[string]*corev1.Secret{"alice-clientconfig": stripped()}}},
			{storage.Naming{}, &fakeLookup{secret: stripped()}},
		} {
			why, by, err := CheckUsernameFor(ctx, tc.lookup, tc.naming, "alice", claim)
			require.NoError(t, err)
			assert.Equal(t, UnavailableClaimed, why)
			assert.Equal(t, ClaimedByYou, by)
		}
	})
}
