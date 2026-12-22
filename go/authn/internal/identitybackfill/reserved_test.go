package identitybackfill

import (
	"context"
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/client-go/rest"
)

// A reservation holds no credential and no strategy, and the backfill leaves
// it as found, with neither a warning nor a stamp, with either naming: its
// first sign-in writes everything.
func TestRunLeavesAReservationAlone(t *testing.T) {
	for _, naming := range []storage.Naming{{}, {Exact: true}} {
		sec := corev1.Secret{}
		sec.Name, sec.Namespace, sec.UID = "alice-clientconfig", ns, "5e2f9c41"
		sec.Annotations = map[string]string{
			storage.UsernameAnnotation: "alice", storage.ClaimAnnotation: `["oidc", "kc", "9"]`}
		if naming.Exact { // by the endpoint; the other by hand, with no marker and a spaced claim
			sec.Annotations[storage.ReservedAtAnnotation] = "2026-12-22T09:00:00Z"
		}
		api := newFakeAPIServer(t, []corev1.Secret{sec})
		logs, l := logtest.Capture()
		res, err := Run(context.Background(), Options{
			RestConfig: &rest.Config{Host: api.URL}, Namespaces: []string{ns}, SelfUsername: "authn",
			Lookup: fakeLookup{}, Log: l, Naming: naming,
		})
		require.NoError(t, err)
		assert.Equal(t, Result{Scanned: 1, Reserved: 1}, res)
		assert.Empty(t, api.updates, "nothing stamped on a reservation")
		assert.NotContains(t, logs.String(), "not backfilled", "and nothing warned")
	}
}
