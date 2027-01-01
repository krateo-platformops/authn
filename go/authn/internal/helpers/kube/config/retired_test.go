package config

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// retiredStub is a blockStub asked whether a username is retired.
type retiredStub struct{ blockStub }

func (r *retiredStub) Retired(ctx context.Context, username string) (bool, error) {
	return r.Blocked(ctx, username)
}

// A retired username is refused to every strategy: a person's as blocked (its
// object is), a service's as a name that can't be had, before anything is
// written, and after it when it was retired meanwhile.
func TestARetiredUsernameIsRefusedToEveryStrategy(t *testing.T) {
	service := func(name string) userinfo.Info {
		u := userinfo.NewDefaultUser(name, "", []string{"devs"}, nil)
		u.Subject = userinfo.Subject{Issuer: "idp", ID: "sub-" + name}
		return u
	}
	generator := func(blocked, retired []bool, errAt map[int]error) (*kubeconfigGenerator, *storeAPI, *retiredStub) {
		gen, api := blockGenerator(t, &blockStub{seq: blocked})
		r := &retiredStub{blockStub{seq: retired, errAt: errAt}}
		Retired(r)(gen)
		return gen, api, r
	}
	nothingLeft := func(api *storeAPI) {
		t.Helper()
		for name, sec := range api.stored {
			assert.False(t, storage.HasCredential(sec), name)
		}
	}
	for _, s := range []storage.Strategy{storage.StrategyBasic, storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC, storage.StrategyServiceAccount} {
		gen, api, r := generator([]bool{true}, []bool{true}, nil)
		want, cause, u := RefusalAccountBlocked, status.CauseAccountBlocked, service("alice")
		if s == storage.StrategyServiceAccount {
			want, cause = RefusalClaimed, status.CauseUsernameUnavailable
		} else {
			u = person("alice", s)
		}
		_, err := gen.Generate(s, u)
		require.Error(t, err, s)
		assert.Equal(t, want, RefusalOf(err), s)
		assert.Equal(t, cause, causeErr(t, err).Cause, s)
		assert.Equal(t, http.StatusForbidden, causeErr(t, err).Code, s)
		assert.NotContains(t, err.Error(), "retired", s)
		assert.Empty(t, api.written, s)
		if s == storage.StrategyServiceAccount {
			assert.Equal(t, []string{"alice"}, r.asked)
		}
	}

	gen, api, r := generator(nil, []bool{false, true}, nil)
	_, err := gen.Generate(storage.StrategyServiceAccount, service("cdc-x"))
	require.Error(t, err)
	assert.Equal(t, RefusalClaimed, RefusalOf(err))
	assert.Equal(t, 2, r.calls, "before and after")
	nothingLeft(api)

	// Nobody can tell: 503, and nothing stays.
	for _, i := range []int{0, 1} {
		gen, api, _ = generator(nil, nil, map[int]error{i: errors.New("apiserver down")})
		_, err = gen.Generate(storage.StrategyServiceAccount, service("cdc-x"))
		assert.Equal(t, http.StatusServiceUnavailable, causeErr(t, err).Code)
		nothingLeft(api)
	}

	gen, _, _ = generator([]bool{true}, nil, nil)
	_, err = gen.Generate(storage.StrategyServiceAccount, service("cdc-x"))
	require.NoError(t, err, "a name that isn't retired")
}
