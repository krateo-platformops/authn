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

// A marker on a Secret that still holds a credential disagrees with the shape:
// warned by uid, counted skipped, not written.
func TestRunWarnsOnAMarkerThatDisagreesWithTheShape(t *testing.T) {
	sec := clientConfig(t, "alice-clientconfig", cert(t, "alice", []string{"devs"}), map[string]string{
		storage.StrategyAnnotation:             "oidc",
		storage.GroupsAnnotation:               "devs",
		storage.CredentialStrippedAtAnnotation: "2026-12-10T12:00:00Z",
	})
	sec.UID = "5e2f9c41"
	api := newFakeAPIServer(t, []corev1.Secret{sec})
	logs, l := logtest.Capture()
	res, err := Run(context.Background(), Options{
		RestConfig: &rest.Config{Host: api.URL}, Namespaces: []string{ns}, SelfUsername: "authn",
		Lookup: fakeLookup{}, Log: l,
	})
	require.NoError(t, err)
	assert.Equal(t, Result{Scanned: 1, Skipped: 1}, res)
	assert.Empty(t, api.updates)
	assert.Contains(t, logs.String(), "5e2f9c41")
	logtest.NoIdentity(t, logs)
}
