package readerstest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Credential is a Secret as authn stores one for username: a certificate for
// the username and groups, and authn's annotations. With the username in
// UsernameAnnotation only for a delegated one, as with legacy naming.
func Credential(t testing.TB, name, username string, strategy storage.Strategy, groups ...string) *corev1.Secret {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: username, Organization: groups},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	crt := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	return &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: Namespace, Annotations: map[string]string{
			storage.StrategyAnnotation: string(strategy),
			storage.GroupsAnnotation:   strings.Join(groups, "\n"),
			storage.ClaimAnnotation:    storage.EncodeClaim(strategy, "idp", "sub-"+username),
		}},
		Data: map[string][]byte{storage.ClientCertLabel: []byte(crt), storage.ClientKeyLabel: []byte("key")},
	}
}

// Session, StepUp and Delegated are the three credentials of a person.
func Session(t testing.TB, naming storage.Naming, username string) *corev1.Secret {
	return Credential(t, naming.SessionName(username), username, storage.StrategyOIDC, "devs", userinfo.HumanGroup)
}

func StepUp(t testing.TB, naming storage.Naming, username string) *corev1.Secret {
	return Credential(t, naming.StepUpName(username), username, storage.StrategyOIDC, "devs", userinfo.HumanGroup, userinfo.StepUpGroup(2))
}

func Delegated(t testing.TB, username, actor string) *corev1.Secret {
	groups := []string{"devs", userinfo.DelegatedGroup}
	sec := Credential(t, storage.DelegatedSecretName(username, actor, groups), username, storage.StrategyOIDC, groups...)
	sec.Annotations[storage.UsernameAnnotation], sec.Annotations[endpoints.ActorAnnotation] = username, actor
	return sec
}
