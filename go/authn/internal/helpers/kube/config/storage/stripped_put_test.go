package storage

import (
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
)

// A returning person signs in over their stripped session Secret (expired
// credential removed, claim kept) through the normal update path: it is
// rewritten with a fresh certificate and key, whose claim another identity
// can't take.
func TestPutRewritesAStrippedSecret(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	claim := EncodeClaim(StrategyOIDC, "kc", "sub-alice")
	stripped := corev1.Secret{ObjectMeta: metav1.ObjectMeta{
		Name: "alice-clientconfig", Namespace: "krateo-system", UID: k8stypes.UID("uid-a"), ResourceVersion: "3",
		Annotations: map[string]string{StrategyAnnotation: "oidc", ClaimAnnotation: claim, UsernameAnnotation: "alice",
			CredentialStrippedAtAnnotation: "2026-12-10T12:00:00Z"},
	}, Data: map[string][]byte{CALabel: []byte("ca")}}

	for name, naming := range map[string]Naming{"legacy": {}, "exact": exactNaming} {
		t.Run(name, func(t *testing.T) {
			api, rc := newSecretsAPI(t, stripped)
			w, err := NewStore(rc, naming).Put("alice", nfoFor(t, StrategyOIDC, "alice", claim, "devs"))
			require.NoError(t, err)
			assert.Equal(t, "update", w.Verb)

			got := api.stored["alice-clientconfig"]
			assert.NotEmpty(t, got.Data[ClientCertLabel], "a fresh certificate")
			assert.Equal(t, []byte("k"), got.Data[ClientKeyLabel], "and its key")
			assert.Equal(t, claim, got.Annotations[ClaimAnnotation])
			assert.NotContains(t, got.Annotations, CredentialStrippedAtAnnotation, "a sign-in removes the marker")
		})
	}

	// Another identity's sign-in over it is still refused.
	api, rc := newSecretsAPI(t, stripped)
	_, err := NewStore(rc, exactNaming).Put("alice", nfoFor(t, StrategyOIDC, "alice", EncodeClaim(StrategyOIDC, "kc", "sub-mallory")))
	require.ErrorIs(t, err, ErrClaimedByAnother)
	assert.Empty(t, api.stored["alice-clientconfig"].Data[ClientCertLabel])
}
