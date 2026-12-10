package identitybackfill

import (
	"context"
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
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
