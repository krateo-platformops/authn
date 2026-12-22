package stepupsweep

import (
	"context"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// A reservation is a session Secret's name, never a step-up's or a delegated
// credential's: the sweep doesn't scan it, however old.
func TestSweepNeverTouchesAReservation(t *testing.T) {
	shell := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "alice-clientconfig", Namespace: "krateo-system", ResourceVersion: "1",
		Annotations: map[string]string{storage.UsernameAnnotation: "alice", storage.ClaimAnnotation: `["oidc","kc","9"]`,
			storage.ReservedAtAnnotation: "2020-01-01T00:00:00Z"}}}
	c := fake.NewSimpleClientset(shell)
	res, err := Sweep(context.Background(), Options{Client: c, Namespaces: []string{"krateo-system"},
		Now: func() time.Time { return now }, Log: zerolog.Nop()})
	require.NoError(t, err)
	assert.Equal(t, Result{}, res)
	assert.Equal(t, []string{"alice-clientconfig"}, names(t, c, "krateo-system"))
}
