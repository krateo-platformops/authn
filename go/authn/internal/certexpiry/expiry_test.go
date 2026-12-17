//go:build integration && expiry
// +build integration,expiry

// Package certexpiry proves, against a real apiserver (kind), the bound the
// platform's revocation story rests on (authn#217): a person's client
// certificate, issued by authn's real generator through the real CSR signer,
// authenticates before its NotAfter and is refused with HTTP 401 after it, and
// the session token authn would issue for it never outlives it.
//
// The Kubernetes CSR API refuses expirationSeconds below 600, so the shortest
// certificate is ten minutes and this suite waits past it. It therefore has its
// own build tag (`integration && expiry`) and runs on a schedule, not on every
// pull request. The granted NotAfter is read off the issued certificate: the
// signer may grant less than was requested.
package certexpiry

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/encode"
	"github.com/krateo-platformops/authn/internal/helpers/kube"
	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/e2e"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authnv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/e2e-framework/pkg/env"
	"sigs.k8s.io/e2e-framework/pkg/envconf"
	"sigs.k8s.io/e2e-framework/pkg/envfuncs"
	"sigs.k8s.io/e2e-framework/pkg/features"
	"sigs.k8s.io/e2e-framework/support/kind"
)

var testenv env.Environment

const (
	authnNS     = "krateo-system"
	clusterName = "authn-expiry-test"
	// The one identity the suite uses and may print.
	testUser  = "expiry-test-user"
	testGroup = "expiry-test-group"
	// skew is how long past NotAfter the suite waits before asserting the refusal.
	skew = 30 * time.Second
	// maxOut is the farthest NotAfter the suite accepts: the apiserver may grant
	// less than the 10 minutes asked, never much more.
	maxOut = 20 * time.Minute
)

func TestMain(m *testing.M) {
	restore := e2e.PinKubeconfig("authn-expiry")
	testenv = env.New()
	testenv.Setup(
		envfuncs.CreateCluster(kind.NewProvider(), clusterName),
		e2e.CreateNamespace(authnNS),
	).Finish(envfuncs.DestroyCluster(clusterName))
	code := testenv.Run(m)
	restore()
	os.Exit(code)
}

// openLookup is a cluster in which no name is claimed, provisioned or bound:
// the name guard is not what this suite proves.
type openLookup struct{}

func (openLookup) SessionSecret(context.Context, string) (*corev1.Secret, error) { return nil, nil }
func (openLookup) Secret(context.Context, string) (*corev1.Secret, error)        { return nil, nil }
func (openLookup) Provisioned(context.Context, string) (bool, error)             { return false, nil }
func (openLookup) BoundAsUser(context.Context, string) (bool, error)             { return false, nil }

// whoAmI asks the apiserver, with a fresh client (no shared transport) built from
// the certificate and key, who it thinks the caller is.
func whoAmI(ctx context.Context, rc *rest.Config, crt, key []byte) (*authnv1.SelfSubjectReview, error) {
	cs, err := kubernetes.NewForConfig(&rest.Config{Host: rc.Host,
		TLSClientConfig: rest.TLSClientConfig{CAData: rc.CAData, CertData: crt, KeyData: key}})
	if err != nil {
		return nil, err
	}
	return cs.AuthenticationV1().SelfSubjectReviews().Create(ctx, &authnv1.SelfSubjectReview{}, metav1.CreateOptions{})
}

func TestPersonCertificateStopsAtItsTTL(t *testing.T) {
	f := features.New("a person's client certificate expires at its TTL").
		Assess("accepted before NotAfter, refused with 401 after, token clamped", func(ctx context.Context, t *testing.T, cfg *envconf.Config) context.Context {
			t.Setenv("POD_NAMESPACE", authnNS)
			t.Setenv(util.NamespaceEnvVar, authnNS)
			rc := cfg.Client().RESTConfig()

			// The real generator, the real CSR signer: no CSRClient, no fake store.
			gen := kubeconfig.NewGenerator(rc,
				kubeconfig.CAData(base64.StdEncoding.EncodeToString(rc.CAData)), kubeconfig.KubernetesURL(rc.Host),
				kubeconfig.Lookup(openLookup{}),
				kubeconfig.CertDuration(kubeconfig.MinCertDuration))

			person := userinfo.NewDefaultUser(testUser, "id-1", []string{testGroup}, nil)
			person.Subject = userinfo.Subject{Issuer: "kind-test", ID: "expiry-1"}
			requestedAt := time.Now()
			issued, err := gen.Generate(storage.StrategyBasic, userinfo.NewHumanUser(person))
			require.NoError(t, err)

			// The window is the issued certificate's own, never the requested one.
			var kc kubeconfig.KubeConfig
			require.NoError(t, json.Unmarshal(issued.Kubeconfig, &kc))
			require.Len(t, kc.Users, 1)
			crtB64, keyB64 := kc.Users[0].CertInfo.ClientCertificateData, kc.Users[0].CertInfo.ClientKeyData
			cert, err := kube.ParseCertificateBase64(crtB64)
			require.NoError(t, err)
			crt, err := base64.StdEncoding.DecodeString(crtB64)
			require.NoError(t, err)
			key, err := base64.StdEncoding.DecodeString(keyB64)
			require.NoError(t, err)

			notAfter := cert.NotAfter
			t.Logf("requested %s; granted certificate NotBefore->NotAfter %s; NotAfter minus the moment of the request %s; Issued.NotAfter equals the certificate's: %t",
				kubeconfig.MinCertDuration, kube.Lifetime(cert), notAfter.Sub(requestedAt).Round(time.Second), issued.NotAfter.Equal(notAfter))
			require.WithinDuration(t, notAfter, requestedAt, maxOut, "a certificate valid for more than %s defeats the test's wait", maxOut)
			require.True(t, notAfter.After(time.Now()), "the certificate must be valid when issued")

			// CONTROL: before NotAfter the apiserver authenticates it as the person.
			review, err := whoAmI(ctx, rc, crt, key)
			require.NoError(t, err, "control: the certificate is accepted before its NotAfter")
			t.Logf("control, before NotAfter: authenticated as %s, groups contain %s: %t",
				review.Status.UserInfo.Username, testGroup, contains(review.Status.UserInfo.Groups, testGroup))
			assert.Equal(t, testUser, review.Status.UserInfo.Username)
			assert.Contains(t, review.Status.UserInfo.Groups, testGroup)

			// The clamp: a token requested for 24h gets no more than the certificate has left.
			now := time.Now()
			d := encode.TokenDuration(24*time.Hour, notAfter)
			exp := now.Add(d)
			t.Logf("token requested for 24h is clamped to %s; exp %s is not after NotAfter %s: %t",
				d.Round(time.Second), exp.UTC().Format(time.RFC3339), notAfter.UTC().Format(time.RFC3339), !exp.After(notAfter))
			assert.Positive(t, d)
			assert.Less(t, d, 24*time.Hour)
			assert.False(t, exp.After(notAfter), "the token's exp must not exceed the certificate's NotAfter")

			// Wait until NotAfter plus skew. Poll, so a stuck apiserver or cancelled
			// context ends it; the deadline is the real NotAfter, not an assumption.
			deadline := notAfter.Add(skew)
			t.Logf("waiting %s for NotAfter plus %s", time.Until(deadline).Round(time.Second), skew)
			tick := time.NewTicker(5 * time.Second)
			defer tick.Stop()
			for time.Now().Before(deadline) {
				select {
				case <-ctx.Done():
					t.Fatalf("cancelled while waiting for the certificate to expire: %v", ctx.Err())
				case <-tick.C:
				}
			}

			// The same request, the same certificate: 401.
			_, err = whoAmI(ctx, rc, crt, key)
			require.Error(t, err, "the certificate must be refused after its NotAfter")
			var status apierrors.APIStatus
			require.True(t, errors.As(err, &status), "the refusal is an apiserver Status, got %T", err)
			code := status.Status().Code
			t.Logf("after NotAfter+%s: HTTP %d (%s)", skew, code, status.Status().Reason)
			require.Equal(t, int32(http.StatusUnauthorized), code)
			assert.True(t, apierrors.IsUnauthorized(err))
			return ctx
		}).Feature()
	testenv.Test(t, f)
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
