package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	certv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
)

// newComponents gives every component that names or reads session Secrets
// main's naming: the renewer, the backfill and the login generator (whose
// refusal names john.doe's exact Secret with exact names on, its legacy one
// off). The other options keep what main passes.
func TestNewComponentsGiveEveryComponentTheNaming(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	for _, tc := range []struct {
		naming storage.Naming
		secret string
	}{
		{storage.Naming{Exact: true}, "john.doe-clientconfig"},
		// Legacy naming rewrites john.doe to johndoe-clientconfig, which may be
		// another user's, so the refusal names none (authn#138).
		{storage.Naming{}, ""},
	} {
		c := newComponents(componentConfig{
			RestConfig: &rest.Config{Host: srv.URL, TLSClientConfig: rest.TLSClientConfig{CAData: []byte("ca")}},
			Naming:     tc.naming, Log: zerolog.Nop(),
			KubernetesURL: "https://k8s.example", ClusterName: "krateo", CertDuration: time.Hour,
			SelfUsername: "authn", StorageNamespace: "krateo-system",
			ServiceCertDuration: 2 * time.Hour, RenewalThreshold: 0.5,
		})
		assert.Equal(t, tc.naming, c.Renewer.Naming, "renewer, exact=%v", tc.naming.Exact)
		assert.Equal(t, tc.naming, c.Backfill.Naming, "backfill, exact=%v", tc.naming.Exact)

		// A system: group is refused before anything is read or minted; the
		// refusal names the Secret the generator would have written.
		u := userinfo.NewDefaultUser("john.doe", "1", []string{"system:masters"}, nil)
		u.Subject = userinfo.Subject{Issuer: "kc", ID: "x"}
		issued, err := c.Generator.Generate(storage.StrategyBasic, u)
		require.Error(t, err)
		assert.Equal(t, tc.secret, issued.Secret.Name, "generator, exact=%v", tc.naming.Exact)

		assert.Equal(t, "authn", c.Renewer.Username)
		assert.Equal(t, "krateo-system", c.Renewer.Namespace)
		assert.Equal(t, "ca", c.Renewer.CAData)
		assert.Equal(t, "https://k8s.example", c.Renewer.ServerURL)
		assert.Equal(t, []string{"authn"}, c.Renewer.Groups)
		assert.Equal(t, 2*time.Hour, c.Renewer.Duration)
		assert.Equal(t, 0.5, c.Renewer.Threshold)
		assert.Equal(t, "authn", c.Backfill.SelfUsername)
	}
}

// main passes the delegation policies' group prefixes in
// componentConfig.ReservedPrefixes, and newComponents hands them to the login
// generator: every login, mapping and client asserting a group under one is
// refused with ReservedGroupNotAllowed. Every other reserved-prefix test builds
// its own generator, so without this one, losing the wiring line leaves only
// the built-in krateo:pam: reserved and nothing fails. The prefix here doesn't
// start with krateo:, so no other guard can refuse it in the wiring's stead.
func TestNewComponentsReserveTheConfiguredPrefixes(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	build := func(prefixes ...string) components {
		return newComponents(componentConfig{
			RestConfig: &rest.Config{Host: srv.URL, TLSClientConfig: rest.TLSClientConfig{CAData: []byte("ca")}},
			Naming:     storage.Naming{Exact: true}, Log: zerolog.Nop(),
			KubernetesURL: "https://k8s.example", ClusterName: "krateo", CertDuration: time.Hour,
			SelfUsername: "authn", StorageNamespace: "krateo-system",
			ServiceCertDuration: 2 * time.Hour, RenewalThreshold: 0.5,
			ReservedPrefixes: prefixes,
		})
	}
	const prefix = "acme:tenant:"
	asserts := func(c components, group string, strategy storage.Strategy) error {
		u := userinfo.NewDefaultUser("john.doe", "1", []string{"devs", group}, nil)
		u.Subject = userinfo.Subject{Issuer: "kc", ID: "x"}
		_, err := c.Generator.Generate(strategy, u)
		return err
	}
	for _, strategy := range []storage.Strategy{storage.StrategyBasic, storage.StrategyOIDC} {
		err := asserts(build(prefix), prefix+"tenant-a", strategy)
		require.Error(t, err, strategy)
		assert.Equal(t, kubeconfig.RefusalPlatformGroup, kubeconfig.RefusalOf(err), "%s: refused as a reserved group: %v", strategy, err)
		st := status.FromError(err)
		require.NotEmpty(t, st.Details.Causes)
		assert.Equal(t, status.CauseReservedGroupNotAllowed, st.Details.Causes[0].Type, strategy)

		// Controls: with no prefix passed, the same group isn't refused as
		// reserved (the generator goes on, and fails against the empty
		// apiserver), and a group outside the prefix never was.
		err = asserts(build(), prefix+"tenant-a", strategy)
		assert.NotEqual(t, kubeconfig.RefusalPlatformGroup, kubeconfig.RefusalOf(err), "%s: no prefix configured: %v", strategy, err)
		err = asserts(build(prefix), "acme:other:tenant-a", strategy)
		assert.NotEqual(t, kubeconfig.RefusalPlatformGroup, kubeconfig.RefusalOf(err), "%s: outside the prefix: %v", strategy, err)
	}
}

// The clients that serve requests have no request limit of their own: every
// sign-in shares them, and with client-go's 5 a second the reads of the block
// run out of time once a few people sign in at the same moment. The leader's
// reconcile keeps the limit, and so does the configuration main hands on.
func TestSignInsDontWaitForEachOther(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404,` +
			`"details":{"name":"somebody","group":"person.authn.krateo.io","kind":"people"}}`))
	}))
	t.Cleanup(srv.Close)
	rc := &rest.Config{Host: srv.URL}
	c := newComponents(componentConfig{RestConfig: rc, Log: zerolog.Nop(), CertDuration: time.Hour, PeopleNamespace: "people"})

	// client-go lets 10 requests through at once and then 5 a second.
	const signIns = 60
	errs := make(chan error, signIns)
	for range signIns {
		go func() {
			_, err := c.Blocks.Blocked(t.Context(), "somebody")
			errs <- err
		}()
	}
	for range signIns {
		require.NoError(t, <-errs)
	}

	assert.Negative(t, c.RequestConfig.QPS)
	assert.Zero(t, rc.QPS, "the background work keeps client-go's limit")
	assert.Zero(t, c.Renewer.RestConfig.QPS)
	assert.Zero(t, c.Backfill.RestConfig.QPS)

	// The control: the reconcile's client, with the limit, can't do the same in the time a read has.
	ctx, cancel := context.WithTimeout(t.Context(), people.ReadDeadline)
	defer cancel()
	var limited error
	for range signIns {
		if _, err := c.PeopleReconcileStore.Get(ctx, "somebody"); err != nil {
			limited = err
		}
	}
	assert.Error(t, limited)
}

// signInAPI is an apiserver with what a basic sign-in needs: a signer that
// issues at once, the CA's ConfigMap and the Secrets.
type signInAPI struct {
	mu      sync.Mutex
	csr     *certv1.CertificateSigningRequest
	secrets map[string]*corev1.Secret
}

func (a *signInAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	const csrs = "/apis/certificates.k8s.io/v1/certificatesigningrequests"
	const ns = "/api/v1/namespaces/krateo-system/"
	a.mu.Lock()
	defer a.mu.Unlock()
	answer := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(code int32, reason metav1.StatusReason) {
		answer(int(code), metav1.Status{TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"}, Status: metav1.StatusFailure, Reason: reason, Code: code})
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		fail(http.StatusInternalServerError, metav1.StatusReasonInternalError)
		return
	}
	switch name := path.Base(r.URL.Path); {
	case r.Method == http.MethodPost && r.URL.Path == csrs:
		csr := &certv1.CertificateSigningRequest{}
		// client-go sends it as protobuf.
		if _, _, err := scheme.Codecs.UniversalDeserializer().Decode(body, nil, csr); err != nil {
			fail(http.StatusBadRequest, metav1.StatusReasonBadRequest)
			return
		}
		csr.TypeMeta = metav1.TypeMeta{Kind: "CertificateSigningRequest", APIVersion: "certificates.k8s.io/v1"}
		csr.Name, csr.UID, csr.ResourceVersion = csr.GenerateName+"1", "uid-csr", "1"
		a.csr = csr
		answer(http.StatusCreated, csr)
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, csrs) && name == "approval":
		if a.csr.Status.Certificate, err = signed(a.csr); err != nil {
			fail(http.StatusInternalServerError, metav1.StatusReasonInternalError)
			return
		}
		a.csr.Status.Conditions = []certv1.CertificateSigningRequestCondition{{Type: certv1.CertificateApproved, Status: corev1.ConditionTrue}}
		answer(http.StatusOK, a.csr)
	case r.Method == http.MethodGet && r.URL.Path == csrs && r.URL.Query().Has("watch"):
		// Answered at once: client-go then lists, and has the certificate.
		fail(http.StatusBadRequest, metav1.StatusReasonBadRequest)
	case r.Method == http.MethodGet && r.URL.Path == csrs:
		answer(http.StatusOK, certv1.CertificateSigningRequestList{
			TypeMeta: metav1.TypeMeta{Kind: "CertificateSigningRequestList", APIVersion: "certificates.k8s.io/v1"},
			ListMeta: metav1.ListMeta{ResourceVersion: "1"}, Items: []certv1.CertificateSigningRequest{*a.csr}})
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, csrs):
		answer(http.StatusOK, metav1.Status{TypeMeta: metav1.TypeMeta{Kind: "Status", APIVersion: "v1"}, Status: metav1.StatusSuccess})
	case r.Method == http.MethodGet && r.URL.Path == ns+"configmaps/kube-root-ca.crt":
		answer(http.StatusOK, corev1.ConfigMap{TypeMeta: metav1.TypeMeta{Kind: "ConfigMap", APIVersion: "v1"}, Data: map[string]string{"ca.crt": "ca"}})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, ns+"secrets/") && a.secrets[name] != nil:
		answer(http.StatusOK, a.secrets[name])
	case r.Method == http.MethodPost && r.URL.Path == ns+"secrets", r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, ns+"secrets/"):
		sec := &corev1.Secret{}
		if err := json.Unmarshal(body, sec); err != nil {
			fail(http.StatusBadRequest, metav1.StatusReasonBadRequest)
			return
		}
		if r.Method == http.MethodPost && a.secrets[sec.Name] != nil {
			fail(http.StatusConflict, metav1.StatusReasonAlreadyExists)
			return
		}
		// As the apiserver stores it: what was sent as StringData is Data.
		sec.Data = map[string][]byte{}
		for k, v := range sec.StringData {
			sec.Data[k] = []byte(v)
		}
		sec.StringData, sec.UID = nil, "uid-secret"
		a.secrets[sec.Name] = sec
		answer(http.StatusOK, sec)
	default:
		fail(http.StatusNotFound, metav1.StatusReasonNotFound)
	}
}

// signed is the certificate csr asks for.
func signed(csr *certv1.CertificateSigningRequest) ([]byte, error) {
	block, _ := pem.Decode(csr.Spec.Request)
	if block == nil {
		return nil, errors.New("not a PEM request")
	}
	req, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: req.Subject, NotBefore: time.Now().Add(-time.Minute),
		NotAfter: time.Now().Add(time.Duration(*csr.Spec.ExpirationSeconds) * time.Second)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, req.PublicKey, key)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), err
}

// The login generator main runs counts the sign-ins: every other test of the
// counter builds its own generator.
func TestNewComponentsCountTheSignIns(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	reader := sdkmetric.NewManualReader()
	before := otel.GetMeterProvider()
	otel.SetMeterProvider(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)))
	t.Cleanup(func() { otel.SetMeterProvider(before) })
	srv := httptest.NewServer(&signInAPI{secrets: map[string]*corev1.Secret{}})
	t.Cleanup(srv.Close)
	c := newComponents(componentConfig{RestConfig: &rest.Config{Host: srv.URL}, Naming: storage.Naming{Exact: true}, Log: zerolog.Nop(),
		KubernetesURL: "https://k8s.example", ClusterName: "krateo", CertDuration: 2 * time.Hour})

	alice := userinfo.NewDefaultUser("alice", "1", []string{"devs"}, nil)
	alice.Subject = userinfo.Subject{Issuer: "krateo-system", ID: "alice"}
	for range 2 {
		issued, err := c.Generator.Generate(storage.StrategyBasic, userinfo.NewHumanUser(alice))
		require.NoError(t, err)
		issued.Record()
	}

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(t.Context(), &rm))
	counted := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "authn.signin.previous_credential" {
				continue
			}
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				if dp.Value > 0 {
					counted[dp.Attributes.Encoded(attribute.DefaultEncoder())] = dp.Value
				}
			}
		}
	}
	assert.Equal(t, map[string]int64{"state=none": 1, "remaining=1h_to_12h,state=valid": 1}, counted)
}

// Off, nothing asks the Person objects whose a username is. On, everything does,
// and the recorder notes it; without the objects' namespace authn doesn't start.
func TestNewComponentsKeepTheOwner(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	cfg := componentConfig{RestConfig: &rest.Config{Host: srv.URL}, Log: zerolog.Nop(), CertDuration: time.Hour, PeopleNamespace: "people"}
	c := newComponents(cfg)
	assert.Nil(t, c.Owners)
	assert.False(t, c.People.KeepOwner)

	cfg.PeopleKeepOwner = true
	c = newComponents(cfg)
	require.NotNil(t, c.Owners)
	assert.True(t, c.People.KeepOwner)

	require.NoError(t, checkKeepOwner(false, ""))
	require.NoError(t, checkKeepOwner(true, "people"))
	require.ErrorContains(t, checkKeepOwner(true, ""), "people.namespace")
}
