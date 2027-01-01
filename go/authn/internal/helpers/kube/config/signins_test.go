package config

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// signInLog is what was counted.
type signInLog struct {
	mu   sync.Mutex
	seen []storage.Previous
}

func (l *signInLog) SignedIn(p storage.Previous) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen = append(l.seen, p)
}

func withSignIns(t *testing.T, c SignInCounter) (*kubeconfigGenerator, *storeAPI) {
	t.Helper()
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newStoreAPI(t, nil)
	cli, _ := fakeSigner(t)
	return NewGenerator(rc, Naming(exact), CAData("ca"), KubernetesURL("https://k8s.example"), CertDuration(time.Hour),
		Log(zerolog.Nop()), Lookup(&namesLookup{}), CSRClient(cli), SignIns(c)).(*kubeconfigGenerator), api
}

// unboundLookup is apiLookup for sign-ins that run at the same time: nobody is
// provisioned or bound, and it records nothing.
type unboundLookup struct{ *apiLookup }

func (unboundLookup) Provisioned(context.Context, string) (bool, error) { return false, nil }
func (unboundLookup) BoundAsUser(context.Context, string) (bool, error) { return false, nil }

// Every person strategy's sign-in is counted once, when it is recorded: the
// first without a credential before it, a repeat with a valid one.
func TestEverySignInIsCountedByThePreviousCredential(t *testing.T) {
	for _, strategy := range []storage.Strategy{storage.StrategyBasic, storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC} {
		t.Run(string(strategy), func(t *testing.T) {
			l := &signInLog{}
			gen, _ := withSignIns(t, l)
			issued, err := gen.Generate(strategy, person("alice", strategy))
			require.NoError(t, err)
			assert.Empty(t, l.seen, "counted once the token is signed")
			issued.Record()
			assert.Equal(t, []storage.Previous{{State: storage.PreviousNone}}, l.seen)

			issued, err = gen.Generate(strategy, person("alice", strategy))
			require.NoError(t, err)
			issued.Record()
			require.Len(t, l.seen, 2)
			assert.Equal(t, storage.PreviousValid, l.seen[1].State)
			assert.Greater(t, l.seen[1].Left, 50*time.Minute)
			assert.LessOrEqual(t, l.seen[1].Left, time.Hour)
		})
	}
}

// Sign-ins of one person that meet, and write again after a conflict, are
// counted once each.
func TestSignInsThatMeetAreCountedOnceEach(t *testing.T) {
	l := &signInLog{}
	gen, api := withSignIns(t, l)
	api.versioned = true
	gen.lookup = unboundLookup{&apiLookup{api: api}}
	const signIns = 10
	errs := make([]error, signIns)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			issued, err := gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC))
			if errs[i] = err; err == nil {
				issued.Record()
			}
		})
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
	states := map[storage.PreviousState]int{}
	for _, p := range l.seen {
		states[p.State]++
	}
	assert.Equal(t, map[storage.PreviousState]int{storage.PreviousNone: 1, storage.PreviousValid: signIns - 1}, states)
}

// A step-up, a delegated credential, a service identity and a sign-in that is
// refused are not counted.
func TestOnlyASuccessfulSignInOfAPersonIsCounted(t *testing.T) {
	l := &signInLog{}
	gen, _ := withSignIns(t, l)
	user := person("alice", storage.StrategyOIDC)

	issued, err := gen.GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(user, 2), 15*time.Minute)
	require.NoError(t, err)
	issued.Record()

	issued, err = gen.GenerateDelegated(storage.StrategyOIDC, delegatedAs("alice", "idp", "1", "devs"), "dispatcher", "c", time.Hour)
	require.NoError(t, err)
	assert.Nil(t, issued.Record)

	svc := userinfo.NewDefaultUser("svc", "random", []string{"devs"}, nil)
	svc.Subject = userinfo.Subject{Issuer: "idp", ID: "svc-sub"}
	for range 2 {
		issued, err = gen.Generate(storage.StrategyServiceAccount, svc)
		require.NoError(t, err)
		issued.Record()
	}

	issued, err = gen.Generate(storage.StrategyOIDC, user, Admit(func(userinfo.Info) error { return errors.New("no") }))
	require.Error(t, err)
	assert.Nil(t, issued.Record)
	assert.Empty(t, l.seen)

	// Without a counter.
	gen, _ = withSignIns(t, nil)
	issued, err = gen.Generate(storage.StrategyOIDC, user)
	require.NoError(t, err)
	issued.Record()
}

// A sign-in ended once its credential was stored is refused, and not counted.
func TestASignInRefusedAfterTheWriteIsNotCounted(t *testing.T) {
	l := &signInLog{}
	gen, _, _, _ := afterWrite(t, exact, map[string]*corev1.Secret{aliceSession: sessionOf(t, aliceSession, "alice")},
		func(a *storeAPI) { endSecret(a, aliceSession) })
	SignIns(l)(gen)
	issued, err := gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC))
	require.Error(t, err)
	assert.Equal(t, RefusalSessionEnded, RefusalOf(err))
	assert.Nil(t, issued.Record)
	assert.Empty(t, l.seen)
}
