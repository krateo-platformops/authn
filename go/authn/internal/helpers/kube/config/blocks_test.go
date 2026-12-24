package config

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/krateo-platformops/plumbing/endpoints"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// blockStub answers the generator's questions in turn: seq[i] for the i-th
// call (the last one repeats), err for a call that fails.
type blockStub struct {
	seq   []bool
	errAt map[int]error
	calls int
	asked []string
}

func (b *blockStub) Blocked(_ context.Context, username string) (bool, error) {
	i := b.calls
	b.calls++
	b.asked = append(b.asked, username)
	if err, ok := b.errAt[i]; ok {
		return false, err
	}
	if len(b.seq) == 0 {
		return false, nil
	}
	return b.seq[min(i, len(b.seq)-1)], nil
}

func blockGenerator(t *testing.T, b BlockReader) (*kubeconfigGenerator, *storeAPI) {
	t.Helper()
	return blockGeneratorNaming(t, b, exact)
}

func blockGeneratorNaming(t *testing.T, b BlockReader, naming storage.Naming) (*kubeconfigGenerator, *storeAPI) {
	t.Helper()
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newStoreAPI(t, nil)
	cli, _ := fakeSigner(t)
	var lookup NameLookup = &fakeLookup{} // nobody has signed in yet
	if naming.Exact {
		lookup = &namesLookup{}
	}
	gen := NewGenerator(rc, Naming(naming), CAData("ca"), KubernetesURL("https://k8s.example"), CertDuration(time.Hour),
		Log(zerolog.Nop()), Lookup(lookup), Blocks(b)).(*kubeconfigGenerator)
	gen.csrClient = cli
	return gen, api
}

func causeErr(t *testing.T, err error) status.CauseError {
	t.Helper()
	var ce status.CauseError
	require.ErrorAs(t, err, &ce)
	return ce
}

// A blocked person is refused 403 AccountBlocked before anything is written,
// at a sign-in and at a step-up alike; the refusal says so.
func TestABlockedPersonIsRefusedBeforeAnythingIsWritten(t *testing.T) {
	for _, stepUp := range []bool{false, true} {
		b := &blockStub{seq: []bool{true}}
		gen, api := blockGenerator(t, b)
		var err error
		if stepUp {
			_, err = gen.GenerateStepUp(storage.StrategyOIDC, person("alice", storage.StrategyOIDC), 15*time.Minute)
		} else {
			_, err = gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC))
		}
		require.Error(t, err, "stepUp=%v", stepUp)
		ce := causeErr(t, err)
		assert.Equal(t, http.StatusForbidden, ce.Code)
		assert.Equal(t, status.CauseAccountBlocked, ce.Cause)
		assert.Equal(t, RefusalAccountBlocked, RefusalOf(err))
		assert.Empty(t, api.written, "nothing is written for a blocked person")
		assert.Equal(t, []string{"alice"}, b.asked)
	}
}

// Blocked while the credential was being written: it is taken back (stripped,
// the Secret and its claim kept) and the sign-in is refused.
func TestABlockSetWhileSigningInTakesTheCredentialBack(t *testing.T) {
	b := &blockStub{seq: []bool{false, true}}
	gen, api := blockGenerator(t, b)
	_, err := gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC))
	require.Error(t, err)
	assert.Equal(t, RefusalAccountBlocked, RefusalOf(err))
	assert.Equal(t, 2, b.calls, "before and after")

	sec := api.stored["alice-clientconfig"]
	require.NotNil(t, sec, "the Secret stays")
	assert.False(t, storage.HasCredential(sec), "the credential is gone")
	assert.NotEmpty(t, sec.Annotations[storage.CredentialStrippedAtAnnotation])
	assert.NotEmpty(t, sec.Annotations[storage.ClaimAnnotation], "the claim stays")
	assert.Equal(t, "alice", sec.Annotations[storage.UsernameAnnotation], "and says whose it is without the certificate")
}

// With legacy naming the Secret has no username annotation, and only its
// certificate says whose it is: the take-back writes the name before that is
// gone, so the limits on it still count for the person.
func TestATakenBackCredentialStillSaysWhoseItIs(t *testing.T) {
	gen, api := blockGeneratorNaming(t, &blockStub{seq: []bool{false, true}}, storage.Naming{})
	_, err := gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC))
	require.Equal(t, RefusalAccountBlocked, RefusalOf(err))
	sec := api.stored["alice-clientconfig"]
	require.NotNil(t, sec)
	assert.False(t, storage.HasCredential(sec))
	assert.Equal(t, "alice", sec.Annotations[storage.UsernameAnnotation])
	assert.True(t, storage.Naming{}.Owns(sec, "alice"))
}

// A block that can't be read fails the sign-in closed (503), before and after
// the write; after it, the credential is taken back.
func TestAnUnreadableBlockFailsClosed(t *testing.T) {
	boom := errors.New("apiserver down")
	b := &blockStub{errAt: map[int]error{0: boom}}
	gen, api := blockGenerator(t, b)
	_, err := gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC))
	ce := causeErr(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, ce.Code)
	assert.Empty(t, api.written)

	b = &blockStub{errAt: map[int]error{1: boom}}
	gen, api = blockGenerator(t, b)
	_, err = gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC))
	ce = causeErr(t, err)
	assert.Equal(t, http.StatusServiceUnavailable, ce.Code)
	sec := api.stored["alice-clientconfig"]
	require.NotNil(t, sec)
	assert.False(t, storage.HasCredential(sec), "written, then taken back")
}

// A service identity is no person: the block is not even asked.
func TestAServiceIdentityIsNeverLookedUpForABlock(t *testing.T) {
	b := &blockStub{seq: []bool{true}}
	gen, _ := blockGenerator(t, b)
	svc := userinfo.NewDefaultUser("cdc-x", "", []string{"devs"}, nil)
	svc.Subject = userinfo.Subject{Issuer: "idp", ID: "sub-cdc-x"}
	_, err := gen.Generate(storage.StrategyServiceAccount, svc)
	require.NoError(t, err)
	assert.Zero(t, b.calls)
}

// A sign-in that arrived before the session's valid-after is refused 401
// SessionEnded and stores nothing; one that arrived at it signs in, and the
// limit stays on the Secret.
func TestASignInOlderThanValidAfterIsRefused(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	limit := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	existing := ownedBy(t, "alice-clientconfig", "alice", map[string]string{
		storage.ClaimAnnotation:        storage.EncodeClaim(storage.StrategyOIDC, "idp", "sub-alice-oidc"),
		storage.UsernameAnnotation:     "alice",
		endpoints.ValidAfterAnnotation: limit.Format(time.RFC3339),
	})
	existing.Namespace = "krateo-system"
	secrets := map[string]*corev1.Secret{"alice-clientconfig": existing}
	api, rc := newStoreAPI(t, secrets)
	gen := exactGenerator(t, rc, secrets)

	_, err := gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC), ArrivedAt(limit.Add(-time.Second)))
	ce := causeErr(t, err)
	assert.Equal(t, http.StatusUnauthorized, ce.Code)
	assert.Equal(t, status.CauseSessionEnded, ce.Cause)
	assert.Equal(t, RefusalSessionEnded, RefusalOf(err))
	assert.Empty(t, api.written[1:], "only the create attempt, which found the Secret")
	assert.InDelta(t, time.Until(limit), ce.RetryAfter, float64(30*time.Second), "it says when a new sign-in is accepted")

	// The limit has passed meanwhile: nothing to wait for.
	passed := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	api.stored["alice-clientconfig"].Annotations[endpoints.ValidAfterAnnotation] = passed.Format(time.RFC3339)
	_, err = gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC), ArrivedAt(passed.Add(-time.Second)))
	assert.Zero(t, causeErr(t, err).RetryAfter)
	api.stored["alice-clientconfig"].Annotations[endpoints.ValidAfterAnnotation] = limit.Format(time.RFC3339)

	_, err = gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC), ArrivedAt(limit))
	require.NoError(t, err)
	assert.Equal(t, limit.Format(time.RFC3339), api.stored["alice-clientconfig"].Annotations[endpoints.ValidAfterAnnotation])
}

func blockedSecret(t *testing.T, name, user string) *corev1.Secret {
	t.Helper()
	sec := ownedBy(t, name, user, map[string]string{
		storage.ClaimAnnotation:    storage.EncodeClaim(storage.StrategyOIDC, "idp", "sub-"+user),
		storage.UsernameAnnotation: user,
		storage.BlockedAnnotation:  "2026-12-23T10:00:00Z",
		storage.StrategyAnnotation: string(storage.StrategyOIDC),
	})
	sec.Namespace = "krateo-system"
	return sec
}

// The block on the session Secret refuses a sign-in with no Person reader at
// all (people.namespace emptied later), and with a reader that says "not
// blocked" (the Person object was deleted): the person stays refused.
func TestTheBlockOnTheSecretRefusesWithoutThePersonObject(t *testing.T) {
	for _, reader := range []BlockReader{nil, &blockStub{seq: []bool{false}}} {
		t.Setenv(util.NamespaceEnvVar, "krateo-system")
		api, rc := newStoreAPI(t, map[string]*corev1.Secret{"alice-clientconfig": blockedSecret(t, "alice-clientconfig", "alice")})
		cli, _ := fakeSigner(t)
		opts := []GeneratorOption{Naming(exact), CAData("ca"), KubernetesURL("https://k8s.example"), CertDuration(time.Hour),
			Log(zerolog.Nop()), Lookup(&namesLookup{secrets: map[string]*corev1.Secret{"alice-clientconfig": api.stored["alice-clientconfig"]}})}
		if reader != nil {
			opts = append(opts, Blocks(reader))
		}
		gen := NewGenerator(rc, opts...).(*kubeconfigGenerator)
		gen.csrClient = cli
		_, err := gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC))
		require.Error(t, err)
		assert.Equal(t, RefusalAccountBlocked, RefusalOf(err))
		assert.Len(t, api.written, 0, "nothing is written")
	}
}

// An identity provider's token is refused by the Secret's block too, with no
// reader involved.
func TestVouchForExchangeRefusesTheBlockOnTheSecret(t *testing.T) {
	l := &namesLookup{secrets: map[string]*corev1.Secret{"alice-clientconfig": blockedSecret(t, "alice-clientconfig", "alice")}}
	_, err := VouchForExchange(t.Context(), l, exact, GroupNames{}, zerolog.Nop(), storage.StrategyOIDC, userAs("alice", "kc", "a"))
	require.Error(t, err)
	assert.Equal(t, RefusalAccountBlocked, RefusalOf(err))
}

// A block set on the Secret between the guard's read and the write (the lookup
// still says unblocked, the apiserver holds the annotation): the write keeps
// the annotation, so the sign-in is refused and the credential taken back.
func TestABlockOnTheSecretSetDuringTheWriteTakesTheCredentialBack(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	stored := blockedSecret(t, "alice-clientconfig", "alice")
	stored.Annotations[storage.ClaimAnnotation] = storage.EncodeClaim(storage.StrategyOIDC, "idp", "sub-alice-oidc")
	seen := stored.DeepCopy()
	delete(seen.Annotations, storage.BlockedAnnotation)
	api, rc := newStoreAPI(t, map[string]*corev1.Secret{"alice-clientconfig": stored})
	gen := exactGenerator(t, rc, map[string]*corev1.Secret{"alice-clientconfig": seen})
	_, err := gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC))
	require.Error(t, err)
	assert.Equal(t, RefusalAccountBlocked, RefusalOf(err))
	got := api.stored["alice-clientconfig"]
	require.NotNil(t, got)
	assert.False(t, storage.HasCredential(got), "the credential is taken back")
	assert.NotEmpty(t, got.Annotations[storage.BlockedAnnotation], "the block stays")
}
