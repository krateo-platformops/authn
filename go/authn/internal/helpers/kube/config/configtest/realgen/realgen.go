// Package realgen builds the REAL credential generator over a fake signer and
// an in-memory store, for a route's test that must prove what the generator
// decides (the reserved-prefix check) rather than what a fake of it records.
// It lives beside configtest, not in it, because it imports the generator and
// the generator's own tests import configtest.
package realgen

import (
	"context"
	"sync"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/rs/zerolog"
	corev1 "k8s.io/api/core/v1"
)

// Gen is the real generator and what it did.
type Gen struct {
	kubeconfig.Generator
	store *memStore
	csrs  *[]string
}

// CSRs are the certificate signing requests the generator sent: one per
// credential minted. A refused identity sends none.
func (g *Gen) CSRs() int { return len(*g.csrs) }

// Stored are the Secrets the generator wrote, by name.
func (g *Gen) Stored() []string {
	g.store.mu.Lock()
	defer g.store.mu.Unlock()
	return append([]string(nil), g.store.names...)
}

// New is the generator with prefixes reserved (kubeconfig.ReservedGroupPrefixes).
func New(t testing.TB, prefixes ...string) *Gen {
	t.Helper()
	signer, created := configtest.FakeSigner(t)
	store := &memStore{}
	gen := kubeconfig.NewGenerator(nil,
		kubeconfig.CAData("ca"), kubeconfig.KubernetesURL("https://k8s.example"),
		kubeconfig.Log(zerolog.Nop()), kubeconfig.Lookup(openLookup{}),
		kubeconfig.Storage(store), kubeconfig.CSRClient(signer),
		kubeconfig.ReservedGroupPrefixes(prefixes...), kubeconfig.CertDuration(time.Hour))
	return &Gen{Generator: gen, store: store, csrs: created}
}

type memStore struct {
	mu    sync.Mutex
	names []string
}

func (m *memStore) Put(name string, nfo *storage.AuthInfo) (storage.Written, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.names = append(m.names, storage.ClientConfigSecretName(name))
	return storage.Written{Namespace: "krateo-system", Name: storage.ClientConfigSecretName(name), Verb: "create", StatusCode: 201}, nil
}

// openLookup is a cluster in which no name is claimed, provisioned or bound.
type openLookup struct{}

func (openLookup) SessionSecret(context.Context, string) (*corev1.Secret, error) { return nil, nil }
func (openLookup) Secret(context.Context, string) (*corev1.Secret, error)        { return nil, nil }
func (openLookup) Provisioned(context.Context, string) (bool, error)             { return false, nil }
func (openLookup) BoundAsUser(context.Context, string) (bool, error)             { return false, nil }
