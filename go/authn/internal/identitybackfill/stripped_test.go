package identitybackfill

import (
	"context"
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/rest"
)

// A person's Secret whose expired credential was stripped holds no
// certificate. The backfill leaves it alone, writes nothing and counts it as
// neither skipped (an error) nor stamped, with exact naming or without.
func TestRunLeavesAStrippedSecretAlone(t *testing.T) {
	stripped := func() corev1.Secret {
		sec := clientConfig(t, "alice-clientconfig", "", map[string]string{
			storage.StrategyAnnotation:             "oidc",
			storage.GroupsAnnotation:               "devs",
			storage.ClaimAnnotation:                storage.EncodeClaim(storage.StrategyOIDC, "https://kc.example/realms/r", "sub-alice"),
			storage.UsernameAnnotation:             "alice",
			storage.CredentialStrippedAtAnnotation: "2026-12-10T12:00:00Z",
		})
		sec.Data = map[string][]byte{storage.CALabel: []byte("ca")}
		return sec
	}
	for name, naming := range map[string]storage.Naming{"legacy": {}, "exact": exactNaming} {
		t.Run(name, func(t *testing.T) {
			api := newFakeAPIServer(t, []corev1.Secret{stripped()})
			res, err := Run(context.Background(), Options{
				RestConfig: &rest.Config{Host: api.URL}, Namespaces: []string{ns}, SelfUsername: "authn",
				Lookup: fakeLookup{}, Log: zerolog.Nop(), Naming: naming,
			})
			require.NoError(t, err)
			assert.Equal(t, Result{Scanned: 1, Stripped: 1}, res)
			assert.Empty(t, api.updates, "nothing is written")
		})
	}
}

// A stripped Secret that doesn't record its username is counted apart, and not
// written either: its name can't be told from what is left.
func TestRunCountsStrippedSecretsWithoutAUsername(t *testing.T) {
	stripped := func(name, username string) corev1.Secret {
		ann := map[string]string{
			storage.StrategyAnnotation:             "oidc",
			storage.GroupsAnnotation:               "devs",
			storage.ClaimAnnotation:                storage.EncodeClaim(storage.StrategyOIDC, "https://kc.example/realms/r", name),
			storage.CredentialStrippedAtAnnotation: "2026-12-10T12:00:00Z",
		}
		if username != "" {
			ann[storage.UsernameAnnotation] = username
		}
		sec := clientConfig(t, name, "", ann)
		sec.Data = map[string][]byte{storage.CALabel: []byte("ca")}
		return sec
	}
	for name, naming := range map[string]storage.Naming{"legacy": {}, "exact": exactNaming} {
		t.Run(name, func(t *testing.T) {
			api := newFakeAPIServer(t, []corev1.Secret{stripped("alice-clientconfig", "alice"), stripped("johndoe-clientconfig", "")})
			res, err := Run(context.Background(), Options{
				RestConfig: &rest.Config{Host: api.URL}, Namespaces: []string{ns}, SelfUsername: "authn",
				Lookup: fakeLookup{}, Log: zerolog.Nop(), Naming: naming,
			})
			require.NoError(t, err)
			assert.Equal(t, Result{Scanned: 2, Stripped: 2, StrippedUnnamed: 1}, res)
			assert.Empty(t, api.updates, "nothing is written")
		})
	}
}

// authn#260: what the backfill writes on a Secret leaves valid-after and the
// block where they are.
func TestRunKeepsValidAfterAndTheBlock(t *testing.T) {
	const va, blocked = "2026-12-23T10:00:00Z", "2026-12-23T10:00:01Z"
	sec := clientConfig(t, "alice-clientconfig", cert(t, "alice", []string{"devs"}), map[string]string{
		endpoints.ValidAfterAnnotation: va, storage.BlockedAnnotation: blocked,
	})
	api := newFakeAPIServer(t, []corev1.Secret{sec})
	_, err := Run(context.Background(), Options{
		RestConfig: &rest.Config{Host: api.URL}, Namespaces: []string{ns}, SelfUsername: "authn",
		Lookup: fakeLookup{}, Log: zerolog.Nop(), Naming: exactNaming,
	})
	require.NoError(t, err)
	written := api.updates["alice-clientconfig"]
	require.NotNil(t, written, "the backfill wrote the identity")
	assert.Equal(t, va, written[endpoints.ValidAfterAnnotation])
	assert.Equal(t, blocked, written[storage.BlockedAnnotation])
}
