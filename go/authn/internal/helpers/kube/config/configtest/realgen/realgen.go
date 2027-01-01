// Package realgen builds the REAL credential generator over a fake signer and
// an in-memory store, for a route's test that must prove what the generator
// decides (the reserved-prefix check) rather than what a fake of it records.
// It lives beside configtest, not in it, because it imports the generator and
// the generator's own tests import configtest.
package realgen

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"sync"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/rs/zerolog"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// Gen is the real generator and what it did.
type Gen struct {
	kubeconfig.Generator
	store  *memStore
	signer *fake.Clientset
	csrs   *[]string
	orgs   [][]string // guarded by store.mu
}

// CSRs are the certificate signing requests the generator sent: one per
// credential minted. A refused identity sends none.
func (g *Gen) CSRs() int { return len(*g.csrs) }

// CSRGroups are the groups (the subject's O) of every certificate signing
// request the generator sent, in order.
func (g *Gen) CSRGroups(t testing.TB) [][]string {
	t.Helper()
	g.store.mu.Lock()
	defer g.store.mu.Unlock()
	return append([][]string(nil), g.orgs...)
}

// Stored are the Secrets the generator wrote, by name.
func (g *Gen) Stored() []string {
	g.store.mu.Lock()
	defer g.store.mu.Unlock()
	return append([]string(nil), g.store.names...)
}

// New is the generator with prefixes reserved (kubeconfig.ReservedGroupPrefixes).
func New(t testing.TB, prefixes ...string) *Gen {
	t.Helper()
	return NewWith(t, kubeconfig.GroupNames{}, prefixes...)
}

// NewWith is New with the operator's rule about group names (groups.reserved,
// groups.requireFullPath).
func NewWith(t testing.TB, names kubeconfig.GroupNames, prefixes ...string) *Gen {
	t.Helper()
	return newGen(t, kubeconfig.ReservedGroupPrefixes(prefixes...), kubeconfig.WithGroupNames(names))
}

// NewRefusing is New with the operator's rule about usernames nobody holds
// (usernames.refusedPrefixes, usernames.refusedParts).
func NewRefusing(t testing.TB, names kubeconfig.RefusedNames) *Gen {
	t.Helper()
	return newGen(t, kubeconfig.WithRefusedNames(names))
}

// NotSigning makes g's signer issue nothing (configtest.NotSigning), and each
// issuance wait a moment only. It returns g.
func (g *Gen) NotSigning(conditions ...certv1.RequestConditionType) *Gen {
	configtest.NotSigning(g.signer, conditions...)
	g.Generator = shortWait{g.Generator}
	return g
}

// shortWait is a generator whose wait for the certificate ends soon, whatever
// the request allows.
type shortWait struct{ kubeconfig.Generator }

func soon(o *kubeconfig.IssueOptions) { o.Until = time.Now().Add(300 * time.Millisecond) }

func (s shortWait) Generate(st storage.Strategy, u userinfo.Info, opts ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	return s.Generator.Generate(st, u, append(opts, soon)...)
}

func (s shortWait) GenerateStepUp(st storage.Strategy, u userinfo.Info, ttl time.Duration, opts ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	return s.Generator.GenerateStepUp(st, u, ttl, append(opts, soon)...)
}

func (s shortWait) GenerateDelegated(st storage.Strategy, u userinfo.Info, actor, claim string, ttl time.Duration, opts ...kubeconfig.IssueOption) (kubeconfig.Issued, error) {
	return s.Generator.GenerateDelegated(st, u, actor, claim, ttl, append(opts, soon)...)
}

func newGen(t testing.TB, opts ...kubeconfig.GeneratorOption) *Gen {
	t.Helper()
	signer, created := configtest.FakeSigner(t)
	store := &memStore{}
	g := &Gen{store: store, csrs: created, signer: signer}
	signer.PrependReactor("create", "certificatesigningrequests", func(a k8stesting.Action) (bool, runtime.Object, error) {
		csr := a.(k8stesting.CreateAction).GetObject().(*certv1.CertificateSigningRequest)
		block, _ := pem.Decode(csr.Spec.Request)
		if block == nil {
			return false, nil, nil
		}
		req, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil {
			return false, nil, nil
		}
		store.mu.Lock()
		g.orgs = append(g.orgs, req.Subject.Organization)
		store.mu.Unlock()
		return false, nil, nil
	})
	gen := kubeconfig.NewGenerator(nil, append([]kubeconfig.GeneratorOption{
		kubeconfig.CAData("ca"), kubeconfig.KubernetesURL("https://k8s.example"),
		kubeconfig.Log(zerolog.Nop()), kubeconfig.Lookup(openLookup{}),
		kubeconfig.Storage(store), kubeconfig.CSRClient(signer),
		kubeconfig.CertDuration(time.Hour)}, opts...)...)
	g.Generator = gen
	return g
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

func (openLookup) Owner(context.Context, string) (storage.Owner, error) {
	return storage.Owner{}, nil
}

func (openLookup) SessionSecret(context.Context, string) (*corev1.Secret, error) { return nil, nil }
func (openLookup) Secret(context.Context, string) (*corev1.Secret, error)        { return nil, nil }
func (openLookup) Provisioned(context.Context, string) (bool, error)             { return false, nil }
func (openLookup) BoundAsUser(context.Context, string) (bool, error)             { return false, nil }
