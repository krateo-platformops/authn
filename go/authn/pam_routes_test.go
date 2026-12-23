package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/pam"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/rest"
)

// No grants, no secrets, no certificates: the exchange never gets that far for
// a request without a verified step-up token.
type noGrants struct{}

func (noGrants) Get(context.Context, string) (*pam.Grant, error) {
	return nil, apierrors.NewNotFound(schema.GroupResource{Group: "breakglass.krateo.io", Resource: "grants"}, "g")
}

type noStore struct{}

func (noStore) Annotations(context.Context, string) (map[string]string, error) {
	return nil, apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, "s")
}
func (noStore) Create(context.Context, *corev1.Secret) (*corev1.Secret, error) {
	panic("the exchange stored a credential for a request with no verified step-up")
}

type noIssuer struct{}

func (noIssuer) Issue(context.Context, zerolog.Logger, string, string, []string, time.Duration) ([]byte, []byte, time.Time, error) {
	panic("the exchange issued a certificate for a request with no verified step-up")
}

func pamRoutes(t *testing.T, cfg *PAMConfig) ([]routes.Route, error) {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	healthy := int32(1)
	return buildRoutes(routeOptions{
		RestConfig: &rest.Config{Host: fakeAPIServer(t).URL}, Generator: &mintCounter{},
		PrivateKey: key, KeyID: "k", JwtDuration: time.Hour, ServiceAccountAudience: "authn",
		SelfUsername: "authn", SnowplowURL: "http://127.0.0.1:1", Healthy: &healthy, Version: "test",
		ServiceName: "authn", PAM: cfg,
	})
}

// POST /pam/exchange is served only when a credentials namespace is
// configured, on the public listener; no request without a verified step-up
// token reaches a Grant, a Secret or the CSR API, or gets key material back.
func TestPAMExchangeSurface(t *testing.T) {
	all, err := pamRoutes(t, nil)
	require.NoError(t, err)
	for _, r := range all {
		assert.NotEqual(t, pam.Path, r.Pattern(), "not served unless configured")
	}
	all, err = pamRoutes(t, &PAMConfig{}) // no namespace
	require.NoError(t, err)
	for _, r := range all {
		assert.NotEqual(t, pam.Path, r.Pattern(), "not served without a credentials namespace")
	}

	all, err = pamRoutes(t, &PAMConfig{CredentialsNamespace: "krateo-pam-credentials",
		Grants: noGrants{}, Store: noStore{}, Issuer: noIssuer{}})
	require.NoError(t, err)
	var got []string
	for _, r := range all {
		got = append(got, r.Method()+" "+r.Pattern())
	}
	sort.Strings(got)
	want := append(append([]string{}, publicSurface...), "POST /pam/exchange")
	sort.Strings(want)
	assert.Equal(t, want, got)

	found, n := probe(routes.Serve(all, testLogger()))
	assert.Empty(t, found)
	t.Logf("%d unauthenticated requests checked", n)

	// Not on the internal listener.
	for _, r := range buildInternalRoutes(routeOptions{RestConfig: &rest.Config{}}) {
		assert.NotEqual(t, pam.Path, r.Pattern())
	}
}

// The exchange asks the cluster nothing when authn starts, so a credentials
// namespace that isn't there keeps nobody from signing in.
func TestPAMExchangeAsksNothingAtStart(t *testing.T) {
	var asked atomic.Int32
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		http.Error(w, "no", http.StatusNotFound)
	}))
	defer api.Close()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	healthy := int32(1)
	all, err := buildRoutes(routeOptions{
		RestConfig: &rest.Config{Host: api.URL}, Generator: &mintCounter{},
		PrivateKey: key, KeyID: "k", JwtDuration: time.Hour, ServiceAccountAudience: "authn",
		SelfUsername: "authn", SnowplowURL: "http://127.0.0.1:1", Healthy: &healthy, Version: "test",
		ServiceName: "authn", PAM: &PAMConfig{CredentialsNamespace: "not-there"},
	})
	require.NoError(t, err)
	assert.Zero(t, asked.Load())
	var served bool
	for _, r := range all {
		served = served || r.Pattern() == pam.Path
	}
	assert.True(t, served)
}

// A certificate subject or group outside the reserved prefix refuses to start.
func TestPAMExchangeRefusesUnreservedPrefixes(t *testing.T) {
	_, err := pamRoutes(t, &PAMConfig{CredentialsNamespace: "ns", Grants: noGrants{}, Store: noStore{}, Issuer: noIssuer{},
		CertSubjectPrefix: "admin:"})
	assert.Error(t, err)
	_, err = pamRoutes(t, &PAMConfig{CredentialsNamespace: "ns", Grants: noGrants{}, Store: noStore{}, Issuer: noIssuer{},
		CertGroupPrefix: "system:"})
	assert.Error(t, err)
	_, err = pamRoutes(t, &PAMConfig{CredentialsNamespace: "ns", Grants: noGrants{}, Store: noStore{}, Issuer: noIssuer{}})
	assert.NoError(t, err, "control: the defaults start")
}
