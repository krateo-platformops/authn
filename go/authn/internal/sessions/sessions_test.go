package sessions

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/people"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

const ns = "krateo-system"

var t0 = time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)

// ended is the valid-after an end at t0 writes.
var ended = endpoints.FormatValidAfter(t0.Add(settle))

type memStore struct{ objs map[string]*people.Person }

func newMem() *memStore { return &memStore{objs: map[string]*people.Person{}} }

func (m *memStore) Get(_ context.Context, u string) (*people.Person, error) {
	if p := m.objs[u]; p != nil {
		c := *p
		return &c, nil
	}
	return nil, nil
}

func (m *memStore) Upsert(_ context.Context, u string, apply func(*people.Person) *people.Person) error {
	var cur *people.Person
	if p := m.objs[u]; p != nil {
		c := *p
		cur = &c
	}
	if n := apply(cur); n != nil {
		n.Username = u
		m.objs[u] = n
	}
	return nil
}

func (m *memStore) DeleteReserved(_ context.Context, u, _ string) (bool, error) {
	if p := m.objs[u]; p != nil && p.State == people.Reserved {
		delete(m.objs, u)
		return true, nil
	}
	return false, nil
}

func (m *memStore) List(context.Context) ([]people.Person, error) {
	var out []people.Person
	for _, p := range m.objs {
		out = append(out, *p)
	}
	return out, nil
}

func cert(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	require.NoError(t, err)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	require.NoError(t, err)
	return []byte(base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
}

func claim(user string) string {
	return storage.EncodeClaim(storage.StrategyOIDC, "idp", "sub-"+user)
}

func session(t *testing.T, name, user string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, UID: types.UID("uid-" + name), ResourceVersion: "1",
		Annotations: map[string]string{
			storage.UsernameAnnotation: user, storage.StrategyAnnotation: "oidc", storage.ClaimAnnotation: claim(user),
			storage.IssuedAtAnnotation: t0.Add(-time.Hour).Format(time.RFC3339),
		}},
		Data: map[string][]byte{storage.ClientCertLabel: cert(t, user), storage.ClientKeyLabel: []byte("k"), storage.CALabel: []byte("ca"), storage.ServerUrlLabel: []byte("https://k8s")}}
}

func reservation(name, user string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns, ResourceVersion: "1",
		Annotations: map[string]string{storage.UsernameAnnotation: user, storage.ClaimAnnotation: claim(user)}}}
}

func delegated(user string) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: storage.DelegatedSecretName(user, "agent", []string{"devs"}), Namespace: ns, UID: "d-" + types.UID(user),
		Annotations: map[string]string{storage.UsernameAnnotation: user, "authn.krateo.io/actor": "agent"}}}
}

func opts(c *fake.Clientset, st people.Store) Options {
	o := Options{Client: c, Namespace: ns, Naming: storage.Naming{Exact: true}, Log: zerolog.Nop(), Now: func() time.Time { return t0 }}
	if st != nil {
		o.People = st
	}
	return o
}

func get(t *testing.T, c *fake.Clientset, name string) *corev1.Secret {
	t.Helper()
	s, err := c.CoreV1().Secrets(ns).Get(context.Background(), name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	require.NoError(t, err)
	return s
}

// okf-feature: end-and-block
func TestEndBlocksEveryNameAndTakesTheCredentialOut(t *testing.T) {
	exact := session(t, "alice-clientconfig", "alice")
	stepUp := session(t, "alice-clientconfig-stepup", "alice")
	// A legacy-named Secret that is another person's (john.doe's johndoe-…):
	// not alice's, left alone.
	other := session(t, "someoneelse-clientconfig", "bob")
	c := fake.NewSimpleClientset(exact, stepUp, other)
	st := newMem()
	res, err := End(t.Context(), opts(c, st), EndRequest{Username: "alice", Block: true})
	require.NoError(t, err)
	assert.True(t, res.Ended)
	assert.True(t, res.Blocked)
	assert.Equal(t, 2, res.CredentialsRemoved)

	for _, n := range []string{"alice-clientconfig", "alice-clientconfig-stepup"} {
		s := get(t, c, n)
		assert.False(t, storage.HasCredential(s), n)
		assert.Equal(t, ended, s.Annotations[endpoints.ValidAfterAnnotation], n)
		assert.NotEmpty(t, s.Annotations[storage.BlockedAnnotation], n)
		assert.NotEmpty(t, s.Annotations[storage.ClaimAnnotation], "the claim stays")
		assert.NotEmpty(t, s.Annotations[storage.CredentialStrippedAtAnnotation])
	}
	assert.Equal(t, people.Blocked, st.objs["alice"].State)
	assert.Equal(t, ended, st.objs["alice"].ValidAfter)
	o := get(t, c, "someoneelse-clientconfig")
	assert.True(t, storage.HasCredential(o), "another person's Secret is untouched")
	assert.Empty(t, o.Annotations[storage.BlockedAnnotation])
}

// okf-feature: end-and-block
func TestEndDeletesTheDelegatedSecretsOfThePersonOnly(t *testing.T) {
	d1, d2 := delegated("alice"), delegated("bob")
	require.True(t, storage.IsDelegatedSecretName(d1.Name))
	c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice"), d1, d2)
	res, err := End(t.Context(), opts(c, nil), EndRequest{Username: "alice"})
	require.NoError(t, err)
	assert.True(t, res.Ended)
	assert.Nil(t, get(t, c, d1.Name))
	assert.NotNil(t, get(t, c, d2.Name))
}

// A legacy-named Secret known only by its certificate (no username annotation)
// is stripped with the annotation added, so ownership stays readable.
func TestEndAddsTheUsernameWhenOwnershipRestsOnTheCertificate(t *testing.T) {
	s := session(t, "alice-clientconfig", "alice")
	delete(s.Annotations, storage.UsernameAnnotation)
	c := fake.NewSimpleClientset(s)
	_, err := End(t.Context(), opts(c, nil), EndRequest{Username: "alice"})
	require.NoError(t, err)
	got := get(t, c, "alice-clientconfig")
	assert.False(t, storage.HasCredential(got))
	assert.Equal(t, "alice", got.Annotations[storage.UsernameAnnotation])
}

// Not the person's by annotation or certificate: left alone, even under a
// name that is theirs.
func TestEndLeavesASecretItCannotTellAlone(t *testing.T) {
	s := session(t, "alice-clientconfig", "alice")
	delete(s.Annotations, storage.UsernameAnnotation)
	s.Data[storage.ClientCertLabel] = []byte("garbage")
	c := fake.NewSimpleClientset(s)
	res, err := End(t.Context(), opts(c, nil), EndRequest{Username: "alice"})
	require.NoError(t, err)
	assert.False(t, res.Ended)
	assert.True(t, storage.HasCredential(get(t, c, "alice-clientconfig")))
}

func TestEndRefusesAClaimantThatIsNotTheHolder(t *testing.T) {
	c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice"))
	st := newMem()
	_, err := End(t.Context(), opts(c, st), EndRequest{Username: "alice", Block: true,
		Claimant: &Claimant{Strategy: storage.StrategyOIDC, Issuer: "idp", Subject: "someone-else"}})
	require.ErrorIs(t, err, ErrNameClaimed)
	assert.True(t, storage.HasCredential(get(t, c, "alice-clientconfig")), "nothing written")
	assert.Empty(t, st.objs)
	_, err = End(t.Context(), opts(c, st), EndRequest{Username: "alice",
		Claimant: &Claimant{Strategy: storage.StrategyOIDC, Issuer: "idp", Subject: "sub-alice"}})
	require.NoError(t, err)
}

// okf-feature: end-and-block
func TestEndRefusesWhatIsNotAPerson(t *testing.T) {
	for _, u := range []string{"", "krateo:pam:user:x", "krateo:delegated:x", "system:anonymous"} {
		_, err := End(t.Context(), opts(fake.NewSimpleClientset(), nil), EndRequest{Username: u})
		assert.ErrorIs(t, err, ErrNotAPerson, u)
	}
	svc := session(t, "svc-clientconfig", "svc")
	svc.Annotations[storage.StrategyAnnotation] = "serviceaccount"
	_, err := End(t.Context(), opts(fake.NewSimpleClientset(svc), nil), EndRequest{Username: "svc"})
	assert.ErrorIs(t, err, ErrNotAPerson)
}

func TestEndBeforeIsBoundedAndNeverMovesValidAfterBack(t *testing.T) {
	c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice"))
	_, err := End(t.Context(), opts(c, nil), EndRequest{Username: "alice", Before: t0.Add(2 * time.Minute)})
	require.ErrorIs(t, err, ErrBeforeTooFar)
	assert.True(t, storage.HasCredential(get(t, c, "alice-clientconfig")))

	// An existing, later valid-after stays; a credential issued at or after
	// "before" is kept, one issued before it is taken out.
	later := t0.Add(30 * time.Second)
	s := session(t, "alice-clientconfig", "alice")
	s.Annotations[endpoints.ValidAfterAnnotation] = endpoints.FormatValidAfter(later)
	s.Annotations[storage.IssuedAtAnnotation] = t0.Add(-time.Minute).Format(time.RFC3339)
	c = fake.NewSimpleClientset(s)
	before := t0.Add(-2 * time.Minute)
	res, err := End(t.Context(), opts(c, nil), EndRequest{Username: "alice", Before: before})
	require.NoError(t, err)
	got := get(t, c, "alice-clientconfig")
	assert.True(t, storage.HasCredential(got), "issued after before: kept")
	assert.Zero(t, res.CredentialsRemoved)
	assert.Zero(t, res.CredentialsRemaining, "kept on purpose, not left over")
	assert.Equal(t, before, res.IssuedBefore)
	assert.Equal(t, claim("alice"), res.Claim)
	assert.Equal(t, endpoints.FormatValidAfter(later), got.Annotations[endpoints.ValidAfterAnnotation], "never moved back")

	// No issued-at counts as issued before.
	s = session(t, "alice-clientconfig", "alice")
	delete(s.Annotations, storage.IssuedAtAnnotation)
	c = fake.NewSimpleClientset(s)
	_, err = End(t.Context(), opts(c, nil), EndRequest{Username: "alice", Before: before})
	require.NoError(t, err)
	assert.False(t, storage.HasCredential(get(t, c, "alice-clientconfig")))
}

func TestEndBlockNeedsAPlaceToRecordIt(t *testing.T) {
	_, err := End(t.Context(), opts(fake.NewSimpleClientset(), nil), EndRequest{Username: "alice", Block: true})
	require.ErrorIs(t, err, ErrPeopleNamespaceNotSet)

	// A name nobody used: the object is the only record.
	st := newMem()
	res, err := End(t.Context(), opts(fake.NewSimpleClientset(), st), EndRequest{Username: "alice", Block: true})
	require.NoError(t, err)
	assert.True(t, res.Blocked)
	assert.False(t, res.Ended)
	assert.Equal(t, people.Blocked, st.objs["alice"].State)

	// With a Secret, the annotation alone is a record when there is no store.
	c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice"))
	_, err = End(t.Context(), opts(c, nil), EndRequest{Username: "alice", Block: true})
	require.NoError(t, err)
	assert.NotEmpty(t, get(t, c, "alice-clientconfig").Annotations[storage.BlockedAnnotation])
}

func TestABlockedReservationKeepsTheReservation(t *testing.T) {
	c := fake.NewSimpleClientset(reservation("alice-clientconfig", "alice"))
	st := newMem()
	res, err := End(t.Context(), opts(c, st), EndRequest{Username: "alice", Block: true})
	require.NoError(t, err)
	assert.True(t, res.Held)
	assert.False(t, res.Ended)
	got := get(t, c, "alice-clientconfig")
	assert.NotEmpty(t, got.Annotations[storage.BlockedAnnotation])
	assert.Empty(t, got.Annotations[endpoints.ValidAfterAnnotation], "a reservation has no valid-after")
	assert.False(t, storage.IsReservation(got), "no longer a plain reservation")
}

// A failure part of the way: what was done stays, the answer says to repeat,
// and the repeat finishes.
//
// okf-feature: end-and-block
func TestEndPartialFailureIsFinishedByARepeat(t *testing.T) {
	c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice"), session(t, "alice-clientconfig-stepup", "alice"))
	fail := true
	c.PrependReactor("update", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if fail && a.(k8stesting.UpdateAction).GetObject().(*corev1.Secret).Name == "alice-clientconfig-stepup" {
			return true, nil, errors.New("boom")
		}
		return false, nil, nil
	})
	st := newMem()
	res, err := End(t.Context(), opts(c, st), EndRequest{Username: "alice", Block: true})
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, 1, res.CredentialsRemoved, "counted although the call failed")
	assert.Equal(t, 1, res.CredentialsRemaining)
	assert.Equal(t, people.Blocked, st.objs["alice"].State, "the block was written first")
	assert.False(t, storage.HasCredential(get(t, c, "alice-clientconfig")))
	assert.True(t, storage.HasCredential(get(t, c, "alice-clientconfig-stepup")))

	fail = false
	_, err = End(t.Context(), opts(c, st), EndRequest{Username: "alice", Block: true})
	require.NoError(t, err)
	assert.False(t, storage.HasCredential(get(t, c, "alice-clientconfig-stepup")))
}

// okf-feature: end-and-block
func TestUnblockLiftsTheAnnotationThenTheObjectAndRestoresNothing(t *testing.T) {
	c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice"))
	st := newMem()
	_, err := End(t.Context(), opts(c, st), EndRequest{Username: "alice", Block: true})
	require.NoError(t, err)

	changed, err := Unblock(t.Context(), opts(c, st), UnblockRequest{Username: "alice"})
	require.NoError(t, err)
	assert.True(t, changed.Changed)
	got := get(t, c, "alice-clientconfig")
	assert.Empty(t, got.Annotations[storage.BlockedAnnotation])
	assert.False(t, storage.HasCredential(got), "restores nothing")
	assert.NotEmpty(t, got.Annotations[endpoints.ValidAfterAnnotation], "valid-after stays")
	assert.Equal(t, people.Active, st.objs["alice"].State)

	changed, err = Unblock(t.Context(), opts(c, st), UnblockRequest{Username: "alice"})
	require.NoError(t, err)
	assert.False(t, changed.Changed, "repeat: nothing")
}

func TestUnblockOfANameNobodyUsedLeavesNothingAndOfAReservationKeepsIt(t *testing.T) {
	st := newMem()
	c := fake.NewSimpleClientset()
	_, err := End(t.Context(), opts(c, st), EndRequest{Username: "alice", Block: true})
	require.NoError(t, err)
	changed, err := Unblock(t.Context(), opts(c, st), UnblockRequest{Username: "alice"})
	require.NoError(t, err)
	assert.True(t, changed.Changed)
	assert.Nil(t, st.objs["alice"], "gone")

	c = fake.NewSimpleClientset(reservation("bob-clientconfig", "bob"))
	_, err = End(t.Context(), opts(c, st), EndRequest{Username: "bob", Block: true})
	require.NoError(t, err)
	_, err = Unblock(t.Context(), opts(c, st), UnblockRequest{Username: "bob"})
	require.NoError(t, err)
	assert.True(t, storage.IsReservation(get(t, c, "bob-clientconfig")), "a plain reservation again")
	assert.Equal(t, people.Reserved, st.objs["bob"].State)
}

// If the Secret can't be lifted, the object is not: the reconcile would only
// block it again, and the answer is "repeat".
func TestUnblockStopsBeforeTheObjectWhenASecretFails(t *testing.T) {
	c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice"))
	st := newMem()
	_, err := End(t.Context(), opts(c, st), EndRequest{Username: "alice", Block: true})
	require.NoError(t, err)
	c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) { return true, nil, errors.New("boom") })
	_, err = Unblock(t.Context(), opts(c, st), UnblockRequest{Username: "alice"})
	require.ErrorIs(t, err, ErrPartial)
	assert.Equal(t, people.Blocked, st.objs["alice"].State)
}

// A Secret created while "end" was at work (the person's first sign-in, or the
// first under the exact name) had no limit to read: the second look ends it.
func TestEndLooksAgainForASecretCreatedMeanwhile(t *testing.T) {
	c := fake.NewSimpleClientset(reservation("other-clientconfig", "other"))
	late := session(t, "alice-clientconfig", "alice")
	gets := 0
	c.PrependReactor("get", "secrets", func(a k8stesting.Action) (bool, runtime.Object, error) {
		if a.(k8stesting.GetAction).GetName() != "alice-clientconfig" {
			return false, nil, nil
		}
		if gets++; gets == 1 {
			require.NoError(t, c.Tracker().Add(late))
			return true, nil, apierrors.NewNotFound(corev1.Resource("secrets"), "alice-clientconfig")
		}
		return false, nil, nil
	})
	res, err := End(t.Context(), opts(c, newMem()), EndRequest{Username: "alice"})
	require.NoError(t, err)
	assert.True(t, res.Ended)
	assert.Equal(t, 1, res.CredentialsRemoved)
	assert.False(t, storage.HasCredential(get(t, c, "alice-clientconfig")))
}

// An unblock changes every Secret before the object, those without the block's
// annotation too, and again after it: a reconcile that is about to write the
// block from an older read meets a conflict, or its write is taken off.
func TestUnblockChangesEverySecretBeforeAndAfterTheObject(t *testing.T) {
	c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice"))
	st := newMem()
	st.objs["alice"] = &people.Person{Username: "alice", State: people.Blocked} // the object only
	var states []people.State
	c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		states = append(states, st.objs["alice"].State)
		return false, nil, nil
	})
	changed, err := Unblock(t.Context(), opts(c, st), UnblockRequest{Username: "alice"})
	require.NoError(t, err)
	assert.True(t, changed.Changed)
	assert.Equal(t, []people.State{people.Blocked, people.Active}, states)
	assert.NotEmpty(t, get(t, c, "alice-clientconfig").Annotations[storage.UnblockedAtAnnotation])

	// Nothing blocked: nothing written.
	states = nil
	changed, err = Unblock(t.Context(), opts(c, st), UnblockRequest{Username: "alice"})
	require.NoError(t, err)
	assert.False(t, changed.Changed)
	assert.Empty(t, states)
}

// A local account and a provider's person can share a name. The claimant says
// which one is meant: the other's sign-in is not ended, and nobody is blocked.
func TestEndOfALocalAccountNeverHitsAProvidersPerson(t *testing.T) {
	local := &Claimant{Strategy: storage.StrategyBasic, Issuer: ns, Subject: "alice"}

	theirs := session(t, "alice-clientconfig", "alice") // signed in through oidc
	unclaimed := theirs.DeepCopy()
	delete(unclaimed.Annotations, storage.ClaimAnnotation) // written before claims
	for name, sec := range map[string]*corev1.Secret{"claimed": theirs, "before claims": unclaimed} {
		t.Run(name, func(t *testing.T) {
			c, st := fake.NewSimpleClientset(sec), newMem()
			_, err := End(t.Context(), opts(c, st), EndRequest{Username: "alice", Block: true, Claimant: local})
			require.ErrorIs(t, err, ErrNameClaimed)
			assert.True(t, storage.HasCredential(get(t, c, "alice-clientconfig")), "untouched")
			assert.Nil(t, st.objs["alice"], "nobody is blocked")
		})
	}

	mine := session(t, "alice-clientconfig", "alice")
	mine.Annotations[storage.StrategyAnnotation] = "basic"
	mine.Annotations[storage.ClaimAnnotation] = storage.EncodeClaim(storage.StrategyBasic, ns, "alice")
	c, st := fake.NewSimpleClientset(mine), newMem()
	res, err := End(t.Context(), opts(c, st), EndRequest{Username: "alice", Block: true, Claimant: local})
	require.NoError(t, err)
	assert.True(t, res.Ended)
	assert.False(t, storage.HasCredential(get(t, c, "alice-clientconfig")))
	assert.Equal(t, people.Blocked, st.objs["alice"].State)
}

// A block ends everything issued until now, whatever "before" says: a credential
// issued since then is taken out too, and valid-after is now, which is all a
// consumer like snowplow reads (authn#260).
func TestABlockEndsEverythingWhateverBeforeSays(t *testing.T) {
	before := t0.Add(-10 * time.Minute)
	s := session(t, "alice-clientconfig", "alice")
	s.Annotations[storage.IssuedAtAnnotation] = t0.Add(-time.Minute).Format(time.RFC3339)
	d := delegated("alice")
	d.Annotations[storage.IssuedAtAnnotation] = t0.Add(-time.Minute).Format(time.RFC3339)
	c, st := fake.NewSimpleClientset(s, d), newMem()

	res, err := End(t.Context(), opts(c, st), EndRequest{Username: "alice", Block: true, Before: before})
	require.NoError(t, err)
	got := get(t, c, "alice-clientconfig")
	assert.False(t, storage.HasCredential(got), "issued after before, taken out all the same")
	assert.Equal(t, ended, got.Annotations[endpoints.ValidAfterAnnotation])
	assert.NotEmpty(t, got.Annotations[storage.BlockedAnnotation])
	assert.Equal(t, 2, res.CredentialsRemoved)
	assert.Equal(t, ended, endpoints.FormatValidAfter(res.IssuedBefore))
	assert.Equal(t, people.Blocked, st.objs["alice"].State)
	assert.Equal(t, ended, st.objs["alice"].ValidAfter)
	_, err = c.CoreV1().Secrets(ns).Get(t.Context(), d.Name, metav1.GetOptions{})
	assert.True(t, apierrors.IsNotFound(err), "the delegated credential goes too")
}

// A token is signed a moment after its credential was stored and checked, so
// valid-after is always more than a second after the end, also for one that
// falls just before, or exactly on, a full second (authn#260).
func TestValidAfterLeavesRoomForATokenBeingSigned(t *testing.T) {
	for _, at := range []time.Duration{0, time.Nanosecond, 500 * time.Millisecond, 999*time.Millisecond + 999*time.Microsecond} {
		for _, block := range []bool{true, false} {
			now := t0.Add(at)
			c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice"))
			o := opts(c, newMem())
			o.Now = func() time.Time { return now }
			_, err := End(t.Context(), o, EndRequest{Username: "alice", Block: block})
			require.NoError(t, err)
			sec := get(t, c, "alice-clientconfig")
			late := now.Add(900 * time.Millisecond).Truncate(time.Second) // an iat has whole seconds
			assert.Equal(t, endpoints.ValidAfterEnded, endpoints.CheckValidAfter(sec, late), "at %s, block %v", at, block)
			again := now.Add(2 * time.Second).Truncate(time.Second)
			assert.Equal(t, endpoints.ValidAfterCurrent, endpoints.CheckValidAfter(sec, again), "a new sign-in, at %s", at)
		}
	}
}

// The limit is taken when the Secret is written, not when the call began.
func TestValidAfterIsTakenAtTheWrite(t *testing.T) {
	c := fake.NewSimpleClientset(session(t, "alice-clientconfig", "alice"))
	now, lost := t0, false
	c.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		if lost {
			return false, nil, nil
		}
		lost, now = true, now.Add(10*time.Second)
		return true, nil, apierrors.NewConflict(corev1.Resource("secrets"), "alice-clientconfig", nil)
	})
	o := opts(c, nil)
	o.Now = func() time.Time { return now }
	res, err := End(t.Context(), o, EndRequest{Username: "alice"})
	require.NoError(t, err)
	want := endpoints.FormatValidAfter(t0.Add(11 * time.Second))
	assert.Equal(t, want, get(t, c, "alice-clientconfig").Annotations[endpoints.ValidAfterAnnotation])
	assert.Equal(t, want, endpoints.FormatValidAfter(res.IssuedBefore), "the record says the same")
}

// With "before", an agent's credential issued since then stays: a repeated call
// never ends what a newer sign-in started.
func TestEndBeforeKeepsANewerDelegatedCredential(t *testing.T) {
	before := t0.Add(-time.Minute)
	for issued, kept := range map[time.Time]bool{before.Add(-time.Second): false, before: true, t0: true} {
		d := delegated("alice")
		d.Annotations[storage.IssuedAtAnnotation] = issued.Format(time.RFC3339)
		c := fake.NewSimpleClientset(d)
		_, err := End(t.Context(), opts(c, nil), EndRequest{Username: "alice", Before: before})
		require.NoError(t, err)
		_, err = c.CoreV1().Secrets(ns).Get(t.Context(), d.Name, metav1.GetOptions{})
		assert.Equal(t, kept, err == nil, "issued %s", issued)
	}
}

// What the Person says about the last sign-in: ended by an "end", and not by one
// whose before is earlier than the sign-in.
func TestEndSaysOnThePersonWhetherTheSignInEnded(t *testing.T) {
	for name, tc := range map[string]struct {
		before time.Time
		want   people.Ended
	}{
		"now":                {time.Time{}, people.EndedYes},
		"before the sign-in": {t0.Add(-2 * time.Hour), people.EndedNo},
		"at the sign-in":     {t0.Add(-time.Hour), people.EndedNo},
		"after the sign-in":  {t0.Add(-30 * time.Minute), people.EndedYes},
	} {
		t.Run(name, func(t *testing.T) {
			c := fake.NewSimpleClientset(issuedAt(session(t, "alice-clientconfig", "alice"), t0.Add(-time.Hour)))
			st := newMem()
			st.objs["alice"] = &people.Person{Username: "alice", State: people.Active, SignInEnded: people.EndedNo}
			_, err := End(t.Context(), opts(c, st), EndRequest{Username: "alice", Before: tc.before})
			require.NoError(t, err)
			assert.Equal(t, tc.want, st.objs["alice"].SignInEnded)
		})
	}
}
