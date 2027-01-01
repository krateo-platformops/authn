package credentialstrip

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/krateo-platformops/audit"
	"github.com/krateo-platformops/audit/audittest"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/auditlog/auditlogtest"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/logtest"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

var now = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

const ns = "krateo-system"

func certData(t *testing.T, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "alice", Organization: []string{"devs"}},
		NotBefore:    notAfter.Add(-24 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return []byte(base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}

var owner = metav1.OwnerReference{APIVersion: "v1", Kind: "ConfigMap", Name: "o", UID: "owner-uid"}

// session is a person's session Secret as authn writes it (exact naming).
func session(t *testing.T, name, strategy string, notAfter time.Time) *corev1.Secret {
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name: name, Namespace: ns, UID: types.UID(name + "-uid"), ResourceVersion: "5",
			Annotations: map[string]string{
				storage.StrategyAnnotation: strategy,
				storage.GroupsAnnotation:   "devs",
				storage.ClaimAnnotation:    storage.EncodeClaim(storage.StrategyOIDC, "https://kc.example/realms/r", "sub-alice"),
				storage.UsernameAnnotation: "alice",
				storage.NotAfterAnnotation: notAfter.UTC().Format(time.RFC3339),
				"example.com/other":        "kept",
			},
			Labels:          map[string]string{storage.PrincipalLabel: "human", storage.UsernameLabelLabel: "alice"},
			OwnerReferences: []metav1.OwnerReference{owner},
		},
		Data: map[string][]byte{
			storage.ClientCertLabel: certData(t, notAfter),
			storage.ClientKeyLabel:  []byte("key"),
			"kubeconfig":            []byte("apiVersion: v1"),
			"token":                 []byte("tok"),
			storage.CALabel:         []byte("ca"),
			storage.ServerUrlLabel:  []byte("https://kube"),
		},
	}
}

func get(t *testing.T, c *fake.Clientset, name string) *corev1.Secret {
	t.Helper()
	s, err := c.CoreV1().Secrets(ns).Get(context.Background(), name, metav1.GetOptions{})
	require.NoError(t, err)
	return s
}

func run(t *testing.T, c *fake.Clientset, naming storage.Naming) Result {
	t.Helper()
	res, err := Strip(context.Background(), Options{Client: c, Namespaces: []string{ns, "", ns}, Naming: naming,
		Now: func() time.Time { return now }, Log: zerolog.Nop()})
	require.NoError(t, err)
	return res
}

func updates(c *fake.Clientset) int {
	n := 0
	for _, a := range c.Actions() {
		if a.GetVerb() == "update" {
			n++
		}
	}
	return n
}

var exactNaming = storage.Naming{Exact: true}

// okf-feature: strip-expired-credentials
func TestStripsAnExpiredPersonAndKeepsTheSecret(t *testing.T) {
	expired := now.Add(-time.Hour)
	for _, strategy := range []string{"basic", "ldap", "oauth", "oidc"} {
		t.Run(strategy, func(t *testing.T) {
			before := session(t, "alice-clientconfig", strategy, expired)
			c := fake.NewSimpleClientset(before.DeepCopy())

			res := run(t, c, exactNaming)
			assert.Equal(t, Result{Scanned: 1, Stripped: 1}, res)

			got := get(t, c, "alice-clientconfig")
			assert.Equal(t, now.UTC().Format(time.RFC3339), got.Annotations[storage.CredentialStrippedAtAnnotation], "the marker is the strip time")
			delete(got.Annotations, storage.CredentialStrippedAtAnnotation)
			assert.Equal(t, before.Annotations, got.Annotations, "claim, strategy, groups, username and the rest are kept")
			assert.Equal(t, before.Labels, got.Labels)
			assert.Equal(t, before.OwnerReferences, got.OwnerReferences)
			assert.Equal(t, map[string][]byte{storage.CALabel: []byte("ca"), storage.ServerUrlLabel: []byte("https://kube")}, got.Data,
				"the certificate, the key, the kubeconfig and the token are gone")
			assert.False(t, HasCredential(got))
			got = get(t, c, "alice-clientconfig")
			assert.True(t, Marked(got))
			assert.True(t, Shaped(got))

			// The next pass has nothing to do.
			c.ClearActions()
			assert.Equal(t, Result{Scanned: 1, Done: 1}, run(t, c, exactNaming))
			assert.Zero(t, updates(c), "an already stripped Secret is not written")
		})
	}
}

// A Secret already carrying the marker and no credential data is done: no write.
func TestAMarkedSecretWithNoCredentialIsDone(t *testing.T) {
	sec := session(t, "alice-clientconfig", "oidc", now.Add(-time.Hour))
	sec.Data = map[string][]byte{storage.CALabel: []byte("ca")}
	sec.Annotations[storage.CredentialStrippedAtAnnotation] = now.Add(-time.Minute).UTC().Format(time.RFC3339)
	c := fake.NewSimpleClientset(sec)
	c.ClearActions()
	assert.Equal(t, Result{Scanned: 1, Done: 1}, run(t, c, exactNaming))
	assert.Zero(t, updates(c))
}

// okf-feature: strip-expired-credentials
func TestStripNeverDeletes(t *testing.T) {
	c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "oidc", now.Add(-time.Hour)))
	run(t, c, exactNaming)
	for _, a := range c.Actions() {
		assert.NotEqual(t, "delete", a.GetVerb())
	}
}

// okf-feature: strip-expired-credentials
func TestLeavesAnUnexpiredCredentialAlone(t *testing.T) {
	c := fake.NewSimpleClientset(
		session(t, "alice-clientconfig", "oidc", now.Add(time.Hour)),
		session(t, "bob-clientconfig", "oidc", now.Add(-2*time.Minute)), // expired within the grace
	)
	c.ClearActions()
	assert.Equal(t, Result{Scanned: 2}, run(t, c, exactNaming))
	assert.Zero(t, updates(c))
	assert.True(t, HasCredential(get(t, c, "alice-clientconfig")))
}

// okf-feature: strip-expired-credentials
func TestOnlyAPersonsSessionSecretIsStripped(t *testing.T) {
	expired := now.Add(-time.Hour)
	for _, tc := range []struct{ name, secret, strategy string }{
		{"serviceaccount", "cdc-clientconfig", "serviceaccount"},
		{"self", "authn-clientconfig", "self"},
		{"unknown", "carol-clientconfig", "unknown"},
		{"no strategy", "dave-clientconfig", ""},
		{"a step-up credential", "alice-clientconfig-stepup", "oidc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sec := session(t, tc.secret, tc.strategy, expired)
			if tc.strategy == "" {
				delete(sec.Annotations, storage.StrategyAnnotation)
			}
			c := fake.NewSimpleClientset(sec)
			c.ClearActions()
			assert.Equal(t, Result{}, run(t, c, exactNaming))
			assert.Zero(t, updates(c))
			assert.True(t, HasCredential(get(t, c, tc.secret)))
		})
	}
}

func TestKeepsASecretWhoseOwnerWouldNotSurvive(t *testing.T) {
	expired := now.Add(-time.Hour)
	noClaim := session(t, "alice-clientconfig", "oidc", expired)
	delete(noClaim.Annotations, storage.ClaimAnnotation)
	noUsername := session(t, "bob-clientconfig", "oidc", expired)
	delete(noUsername.Annotations, storage.UsernameAnnotation)

	t.Run("no claim", func(t *testing.T) {
		for _, naming := range []storage.Naming{{}, exactNaming} {
			c := fake.NewSimpleClientset(noClaim.DeepCopy())
			c.ClearActions()
			assert.Equal(t, Result{Scanned: 1, Kept: 1}, run(t, c, naming))
			assert.Zero(t, updates(c))
		}
	})
	t.Run("exact naming without the username annotation", func(t *testing.T) {
		c := fake.NewSimpleClientset(noUsername.DeepCopy())
		c.ClearActions()
		assert.Equal(t, Result{Scanned: 1, Kept: 1}, run(t, c, exactNaming))
		assert.Zero(t, updates(c))
		assert.True(t, HasCredential(get(t, c, "bob-clientconfig")))
	})
	t.Run("legacy naming decides by the claim alone", func(t *testing.T) {
		c := fake.NewSimpleClientset(noUsername.DeepCopy())
		assert.Equal(t, Result{Scanned: 1, Stripped: 1}, run(t, c, storage.Naming{}))
	})
}

func TestKeepsASecretWithAnUnreadableCertificate(t *testing.T) {
	sec := session(t, "alice-clientconfig", "oidc", now.Add(-time.Hour))
	sec.Data[storage.ClientCertLabel] = []byte("not a certificate")
	c := fake.NewSimpleClientset(sec)
	c.ClearActions()
	assert.Equal(t, Result{Scanned: 1, Kept: 1}, run(t, c, exactNaming))
	assert.Zero(t, updates(c))
}

func TestAConflictIsASkipNotAnError(t *testing.T) {
	c := fake.NewSimpleClientset(
		session(t, "alice-clientconfig", "oidc", now.Add(-time.Hour)),
		session(t, "bob-clientconfig", "oidc", now.Add(-time.Hour)),
	)
	var sent []string
	var rv []string
	c.PrependReactor("update", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		s := a.(k8stesting.UpdateAction).GetObject().(*corev1.Secret)
		sent, rv = append(sent, s.Name), append(rv, s.ResourceVersion)
		if s.Name == "alice-clientconfig" {
			// A login rewrote it since the list.
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, s.Name, nil)
		}
		return false, nil, nil
	})
	res := run(t, c, exactNaming)
	assert.Equal(t, Result{Scanned: 2, Stripped: 1, Conflicts: 1}, res)
	assert.ElementsMatch(t, []string{"alice-clientconfig", "bob-clientconfig"}, sent)
	assert.Equal(t, []string{"5", "5"}, rv, "the write carries the resourceVersion read")
	assert.True(t, HasCredential(get(t, c, "alice-clientconfig")), "the login's credential is left as it wrote it")
}

func TestAnAdmissionRefusalIsCountedAndThePassContinues(t *testing.T) {
	for name, refuse := range map[string]error{
		"403": apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "x", errors.New("trial expired")),
		"400": apierrors.NewBadRequest("denied by a policy"),
	} {
		t.Run(name, func(t *testing.T) {
			c := fake.NewSimpleClientset(
				session(t, "alice-clientconfig", "oidc", now.Add(-time.Hour)),
				session(t, "bob-clientconfig", "oidc", now.Add(-time.Hour)),
			)
			c.PrependReactor("update", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
				if a.(k8stesting.UpdateAction).GetObject().(*corev1.Secret).Name == "alice-clientconfig" {
					return true, nil, refuse
				}
				return false, nil, nil
			})
			res := run(t, c, exactNaming)
			assert.Equal(t, Result{Scanned: 2, Stripped: 1, Refused: 1}, res)
			assert.True(t, HasCredential(get(t, c, "alice-clientconfig")))
			assert.False(t, HasCredential(get(t, c, "bob-clientconfig")))
		})
	}
}

// A pass logs by secret.uid only: neither the Secret's name, its user nor the
// apiserver's error text, which names the Secret.
func TestPassLogsNoIdentity(t *testing.T) {
	name := logtest.User + "-clientconfig"
	for _, tc := range []struct {
		name string
		edit func(*corev1.Secret)
		fail error
		msg  string
	}{
		{"stripped", func(*corev1.Secret) {}, nil, "expired credential removed"},
		{"kept", func(s *corev1.Secret) { delete(s.Annotations, storage.ClaimAnnotation) }, nil, "left in place"},
		{"unreadable", func(s *corev1.Secret) { s.Data[storage.ClientCertLabel] = []byte("x") }, nil, "certificate unreadable"},
		{"refused", func(*corev1.Secret) {}, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, name, errors.New("no")), "update refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sec := session(t, name, "oidc", now.Add(-time.Hour))
			sec.UID = "5e2f9c41"
			tc.edit(sec)
			c := fake.NewSimpleClientset(sec)
			if tc.fail != nil {
				c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, tc.fail })
			}
			logs, l := logtest.Capture()
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // Run makes one pass and returns
			Run(ctx, Options{Client: c, Namespaces: []string{ns}, Naming: exactNaming, Now: func() time.Time { return now }, Log: l})
			require.Contains(t, logs.String(), tc.msg)
			require.Contains(t, logs.String(), "5e2f9c41")
			require.Contains(t, logs.String(), "scanned")
			logtest.NoIdentity(t, logs)
		})
	}
}

// Every strip is one audit record by the controller writer, conformant, and a
// refused one is a failure with the apiserver's status.
//
// okf-feature: strip-expired-credentials
func TestEveryWriteIsAudited(t *testing.T) {
	for _, tc := range []struct {
		name    string
		err     error
		outcome string
		code    int64
	}{
		{"stripped", nil, audit.OutcomeSuccess, 0},
		{"refused", apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "x", errors.New("no")), audit.OutcomeFailure, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctl, rec := auditlogtest.NewController(t, "system:serviceaccount:krateo-system:authn")
			c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "oidc", now.Add(-time.Hour)))
			if tc.err != nil {
				c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, tc.err })
			}
			_, err := Strip(context.Background(), Options{Client: c, Namespaces: []string{ns}, Naming: exactNaming,
				Now: func() time.Time { return now }, Log: zerolog.Nop(), Audit: ctl})
			require.NoError(t, err)
			got := rec.Only(t)
			audittest.AssertConformant(t, audit.WriterController, got)
			audittest.AssertRequiredKeysDetected(t, audit.WriterController, got)
			assert.Equal(t, auditlog.ActionCredentialStripped, auditlogtest.String(got, "krateo.action"))
			assert.Equal(t, "update", auditlogtest.String(got, "krateo.audit.verb"))
			assert.Equal(t, tc.outcome, auditlogtest.String(got, "krateo.audit.outcome"))
			assert.Equal(t, "alice-clientconfig", auditlogtest.String(got, "krateo.audit.object_ref.name"))
			code, _ := auditlogtest.Int(got, "http.response.status_code")
			assert.Equal(t, tc.code, code)
		})
	}
}
