package credentialstrip

import (
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// A reservation (POST /usernames/reserve) is no person's session: it has no
// strategy and no credential, so a pass neither counts it nor writes it (no
// stripped marker on a Secret nobody signed in under), whatever the naming.
func TestAReservationIsNeverStripped(t *testing.T) {
	for _, naming := range []storage.Naming{{}, {Exact: true}} {
		shell := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-clientconfig", Namespace: ns, ResourceVersion: "3",
			Annotations: map[string]string{
				storage.UsernameAnnotation: "alice", storage.ClaimAnnotation: `["oidc","kc","9"]`,
				storage.ReservedAtAnnotation: "2020-01-01T00:00:00Z"}}}
		c := fake.NewSimpleClientset(shell)
		res := run(t, c, naming)
		assert.Equal(t, Result{}, res, "not scanned, not stripped, not kept")
		assert.Equal(t, 0, updates(c))
		got := get(t, c, "alice-clientconfig")
		require.NotContains(t, got.Annotations, storage.CredentialStrippedAtAnnotation)
		assert.True(t, storage.IsReservation(got))
	}
}
