package config

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type personEvent struct {
	kind                string
	username            string
	strategy, principal string
	until               time.Time
	groups              []string
	claim               string
}

type personLog struct {
	events  []personEvent
	arrived []time.Time
}

func (l *personLog) SignedIn(_ context.Context, u, strategy, principal string, arrived, until time.Time, groups []string, claim string) {
	l.arrived = append(l.arrived, arrived)
	l.events = append(l.events, personEvent{"sign-in", u, strategy, principal, until, groups, claim})
}

func (l *personLog) SteppedUp(_ context.Context, u, strategy, principal string, until time.Time) {
	l.events = append(l.events, personEvent{"step-up", u, strategy, principal, until, nil, ""})
}

func withPeople(t *testing.T, r PersonRecorder) *kubeconfigGenerator {
	t.Helper()
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	_, rc := newStoreAPI(t, nil)
	cli, _ := fakeSigner(t)
	gen := NewGenerator(rc, Naming(exact), CAData("ca"), KubernetesURL("https://k8s.example"), CertDuration(time.Hour),
		Log(zerolog.Nop()), Lookup(&namesLookup{}), People(r)).(*kubeconfigGenerator)
	gen.csrClient = cli
	return gen
}

// Every person strategy's sign-in goes through Generate, so each one records
// itself: the strategy, the principal, and when the credential it got ends.
func TestEverySignInIsRecordedOnThePerson(t *testing.T) {
	for _, strategy := range []storage.Strategy{storage.StrategyBasic, storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC} {
		t.Run(string(strategy), func(t *testing.T) {
			l := &personLog{}
			issued, err := withPeople(t, l).Generate(strategy, person("alice", strategy))
			require.NoError(t, err)
			assert.Empty(t, l.events, "recorded once the token is signed")
			issued.Record()
			require.Len(t, l.events, 1)
			assert.Equal(t, personEvent{"sign-in", "alice", string(strategy), "human", issued.NotAfter, []string{"devs", userinfo.HumanGroup}, issued.Claim}, l.events[0])
			assert.NotEmpty(t, issued.Claim)
			assert.False(t, issued.NotAfter.IsZero())
			assert.WithinDuration(t, time.Now(), l.arrived[0], time.Minute, "without ArrivedAt, when the issuance began")
			arrived := time.Now().Add(-time.Second).Truncate(time.Millisecond)
			issued, err = withPeople(t, l).Generate(strategy, person("alice", strategy), ArrivedAt(arrived))
			require.NoError(t, err)
			issued.Record()
			assert.True(t, arrived.Equal(l.arrived[1]))
		})
	}
}

// A step-up records itself as a step-up, with when the step-up credential ends.
func TestStepUpIsRecordedOnThePerson(t *testing.T) {
	l := &personLog{}
	issued, err := withPeople(t, l).GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(person("alice", storage.StrategyOIDC), 2), 15*time.Minute)
	require.NoError(t, err)
	assert.Empty(t, l.events, "recorded once the token is signed")
	issued.Record()
	require.Len(t, l.events, 1)
	assert.Equal(t, personEvent{"step-up", "alice", "oidc", "human", issued.NotAfter, nil, ""}, l.events[0])
}

// Only a person's issuance is recorded, only a successful one, and a generator
// built without the option records nothing.
func TestOnlyASuccessfulSignInOfAPersonIsRecorded(t *testing.T) {
	l := &personLog{}
	gen := withPeople(t, l)

	svc := userinfo.NewDefaultUser("svc", "random", []string{"devs"}, nil)
	svc.Subject = userinfo.Subject{Issuer: "idp", ID: "svc-sub"}
	issued, err := gen.Generate(storage.StrategyServiceAccount, svc)
	require.NoError(t, err)
	issued.Record()
	assert.Empty(t, l.events, "a service identity is not a person")

	issued, err = gen.Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC), Admit(func(userinfo.Info) error { return errors.New("no") }))
	require.Error(t, err)
	assert.Nil(t, issued.Record)
	issued, err = gen.GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(person("alice", storage.StrategyOIDC), 2), 15*time.Minute,
		Admit(func(userinfo.Info) error { return errors.New("no") }))
	require.Error(t, err)
	assert.Nil(t, issued.Record)
	assert.Empty(t, l.events, "a refusal records nothing")

	issued, err = withPeople(t, nil).Generate(storage.StrategyOIDC, person("alice", storage.StrategyOIDC))
	require.NoError(t, err)
	issued.Record()
}
