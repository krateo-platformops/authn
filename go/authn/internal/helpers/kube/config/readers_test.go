package config

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// toldReaders are the readers' calls: username and Secret, one after the other.
type toldReaders struct{ calls []string }

func (r *toldReaders) Stored(username, secret string) {
	r.calls = append(r.calls, username, secret)
}

// The readers are told of every credential stored for a person, by the name it
// really has, and of no service identity's.
func TestReadersAreToldOfEveryCredentialOfAPerson(t *testing.T) {
	for _, strategy := range []storage.Strategy{storage.StrategyBasic, storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC} {
		told := &toldReaders{}
		gen := withLoginTimes(t, nil)
		gen.loginTimes = nil
		Readers(told)(gen)
		_, err := gen.Generate(strategy, person("john.doe", strategy))
		require.NoError(t, err)
		_, err = gen.GenerateStepUp(strategy, userinfo.NewStepUpUser(person("john.doe", strategy), 2), 15*time.Minute)
		require.NoError(t, err)
		assert.Equal(t, []string{"john.doe", "john.doe-clientconfig", "john.doe", "john.doe-clientconfig-stepup"}, told.calls, strategy)
	}

	told := &toldReaders{}
	gen := withLoginTimes(t, nil)
	gen.loginTimes = nil
	Readers(told)(gen)
	svc := userinfo.NewDefaultUser("svc", "random", []string{"devs"}, nil)
	svc.Subject = userinfo.Subject{Issuer: "idp", ID: "svc-sub"}
	_, err := gen.Generate(storage.StrategyServiceAccount, svc)
	require.NoError(t, err)
	_, err = gen.Generate(storage.StrategyOIDC, person("system:admin", storage.StrategyOIDC))
	require.Error(t, err)
	assert.Empty(t, told.calls, "a service identity, and a refused sign-in")
}

// A delegated credential that is used again is told of again: its name may be
// missing since a write that failed.
func TestReadersAreToldOfADelegatedCredentialUsedAgain(t *testing.T) {
	f := newReuseFixture(t)
	told := &toldReaders{}
	Readers(told)(f.gen)
	f.ask(t, 5*time.Minute)
	require.True(t, f.ask(t, 5*time.Minute).Reused)
	assert.Equal(t, []string{"alice", f.name, "alice", f.name}, told.calls)
}

// slowReaders take a while, and say when they are done.
type slowReaders struct{ done atomic.Bool }

func (r *slowReaders) Stored(string, string) {
	time.Sleep(time.Second)
	r.done.Store(true)
}

// An issuance waits for the readers: none returns before they are done.
func TestAnIssuanceWaitsForTheReaders(t *testing.T) {
	f := newReuseFixture(t)
	gen := withLoginTimes(t, nil)
	gen.loginTimes = nil
	alice := person("alice", storage.StrategyOIDC)
	for name, issue := range map[string]func(CredentialReaders) error{
		"session": func(r CredentialReaders) error {
			Readers(r)(gen)
			_, err := gen.Generate(storage.StrategyOIDC, alice)
			return err
		},
		"step-up": func(r CredentialReaders) error {
			Readers(r)(gen)
			_, err := gen.GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(alice, 2), 15*time.Minute)
			return err
		},
		"delegated": func(r CredentialReaders) error {
			Readers(r)(f.gen)
			f.ask(t, 5*time.Minute)
			return nil
		},
	} {
		r := &slowReaders{}
		require.NoError(t, issue(r), name)
		assert.True(t, r.done.Load(), name)
	}
}
