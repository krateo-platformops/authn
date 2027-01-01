package people

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

// certFor mints a client certificate for cn, base64-PEM as a clientconfig
// Secret stores it.
func certFor(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	return []byte(base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}

// Legacy naming has no username annotation, and the Secret's name is a lossy
// rewrite (john.doe's is johndoe-clientconfig): the name is the certificate's
// CommonName. A Secret whose name can't be told is skipped and counted, never
// named after the Secret.
func TestReconcileNamesAPersonFromTheCertificateNeverTheSecretName(t *testing.T) {
	st, _ := realStore()
	legacy := sessionSecret("johndoe-clientconfig", "x", "oidc", humanGroups, "2026-12-23T12:00:00Z")
	delete(legacy.Annotations, storage.UsernameAnnotation)
	legacy.Data = map[string][]byte{storage.ClientCertLabel: certFor(t, "john.doe")}

	stripped := sessionSecret("janedoe-clientconfig", "x", "oidc", humanGroups, "2026-12-23T12:00:00Z")
	delete(stripped.Annotations, storage.UsernameAnnotation)
	stripped.Data = nil // credential stripped: no certificate, no annotation

	unnamedReservation := reservation("ghost")
	delete(unnamedReservation.Annotations, storage.UsernameAnnotation)

	kc := fake.NewSimpleClientset(legacy, stripped, unnamedReservation)
	o := reconcileOpts(st, kc)
	o.Naming = storage.Naming{}
	res, err := Reconcile(context.Background(), o)
	require.NoError(t, err)
	assert.Equal(t, ReconcileResult{Sessions: 1, Written: 1, Unnamed: 1}, res)

	got, _ := st.Get(context.Background(), "john.doe")
	require.NotNil(t, got, "the person the certificate names")
	assert.Equal(t, Active, got.State)
	for _, wrong := range []string{"johndoe", "janedoe", "ghost"} {
		p, _ := st.Get(context.Background(), wrong)
		assert.Nil(t, p, "never an object named after a Secret: "+wrong)
	}
}

// A retry of a failed sign-in runs up to a minute later. If the person signed
// in again at another replica meanwhile, it must not put the older credentialUntil
// and groups back.
func TestRetryOfASignInDoesNotGoBehindTheStoredState(t *testing.T) {
	real, _ := realStore()
	gate := make(chan time.Time)
	a := &Recorder{Store: &flaky{Store: real, fails: 1}, IncludeGroups: true, After: func(time.Duration) <-chan time.Time { return gate }, Log: zerolog.Nop()}
	b := &Recorder{Store: real, IncludeGroups: true, After: never, Log: zerolog.Nop()}

	a.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, at(12, 0), []string{"old"}, "") // fails, waits
	require.Equal(t, 1, a.Pending())
	b.SignedIn(context.Background(), "alice", "ldap", "human", signedIn, at(13, 0), []string{"new"}, "") // the other replica

	gate <- time.Time{}
	a.Wait()
	got, _ := real.Get(context.Background(), "alice")
	assert.Equal(t, "2026-12-23T13:00:00Z", got.CredentialUntil)
	assert.Equal(t, "ldap", got.Strategy)
	assert.Equal(t, []string{"new"}, got.IssuedGroups)

	// The same for a step-up.
	real2, _ := realStore()
	a2 := &Recorder{Store: &flaky{Store: real2, fails: 1}, After: func(time.Duration) <-chan time.Time { return gate }, Log: zerolog.Nop()}
	b2 := &Recorder{Store: real2, After: never}
	a2.SteppedUp(context.Background(), "alice", "oidc", "human", at(12, 0))
	b2.SteppedUp(context.Background(), "alice", "oidc", "human", at(13, 0))
	gate <- time.Time{}
	a2.Wait()
	got, _ = real2.Get(context.Background(), "alice")
	assert.Equal(t, "2026-12-23T13:00:00Z", got.StepUpUntil)
}

// The first write, inside the sign-in, is the newest event there is: it is
// written as it is, and a retry of an older failed one is what is guarded.
func TestFirstWriteOfASignInIsNotGuarded(t *testing.T) {
	st, _ := realStore()
	r := &Recorder{Store: st, After: never}
	r.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, at(13, 0), nil, "")
	r.SignedIn(context.Background(), "alice", "oidc", "human", signedIn, at(12, 0), nil, "") // a clock that went back
	got, _ := st.Get(context.Background(), "alice")
	assert.Equal(t, "2026-12-23T12:00:00Z", got.CredentialUntil)
}

// 1000 unchanged people: a pass lists the objects once and reads and writes
// none of them.
func TestReconcileOverUnchangedPeopleReadsAndWritesNothing(t *testing.T) {
	c := newClient()
	st := NewStore(c, ns)
	kc := fake.NewSimpleClientset()
	for i := 0; i < 1000; i++ {
		u := fmt.Sprintf("user%04d", i)
		_, err := kc.CoreV1().Secrets("krateo-system").Create(context.Background(),
			sessionSecret(u+"-clientconfig", u, "oidc", humanGroups, "2026-12-23T12:00:00Z"), metav1.CreateOptions{})
		require.NoError(t, err)
	}
	o := reconcileOpts(st, kc)
	res, err := Reconcile(context.Background(), o)
	require.NoError(t, err)
	assert.Equal(t, 1000, res.Written)

	c.ClearActions()
	res, err = Reconcile(context.Background(), o)
	require.NoError(t, err)
	assert.Equal(t, ReconcileResult{Sessions: 1000}, res)
	verbs := map[string]int{}
	for _, a := range c.Actions() {
		verbs[a.GetVerb()]++
	}
	assert.Equal(t, map[string]int{"list": 1}, verbs, "one list, no get, no write")
}
