package config

import (
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// The marker of a person's sign-in is on person strategies' credentials only:
// a serviceaccount, self or delegated identity that still carries it was
// built around userinfo's guard, and is refused loudly. A person's session or
// step-up credential may carry it.
func TestCheckGroupsHumanMarker(t *testing.T) {
	gen := NewGenerator(&rest.Config{Host: "https://unreachable.invalid"}).(*kubeconfigGenerator)
	marked := []string{"devs", userinfo.HumanGroup}
	stepUp := []string{"devs", userinfo.HumanGroup, userinfo.StepUpGroup(2)}

	for _, tc := range []struct {
		name     string
		strategy storage.Strategy
		kind     groupsKind
		groups   []string
		refused  bool
	}{
		{"basic session", storage.StrategyBasic, groupsSession, marked, false},
		{"ldap session", storage.StrategyLDAP, groupsSession, marked, false},
		{"oauth session", storage.StrategyOAuth, groupsSession, marked, false},
		{"oidc session", storage.StrategyOIDC, groupsSession, marked, false},
		{"oidc step-up", storage.StrategyOIDC, groupsStepUp, stepUp, false},
		{"serviceaccount session", storage.StrategyServiceAccount, groupsSession, marked, true},
		{"serviceaccount without it", storage.StrategyServiceAccount, groupsSession, []string{"devs"}, false},
		{"self", storage.StrategySelf, groupsSession, marked, true},
		{"delegated of an oidc person", storage.StrategyOIDC, groupsDelegated, marked, true},
		{"delegated of a basic person", storage.StrategyBasic, groupsDelegated, marked, true},
		{"delegated without it", storage.StrategyOIDC, groupsDelegated, []string{"devs"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			user := &userinfo.DefaultUser{Name: "alice", ID: "1", Groups: tc.groups}
			err := gen.checkGroups(tc.strategy, user, tc.kind, zerolog.Nop())
			if tc.refused {
				require.ErrorContains(t, err, "marks a person's sign-in")
				return
			}
			require.NoError(t, err)
		})
	}
}

// Through the real generator: every person strategy's session credential
// records the marker (on its Secret's groups annotation, the groups of the
// certificate and of the token alike), and a serviceaccount login that carries
// it is refused before anything is written.
func TestGenerateHumanMarker(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	person := func(strategy storage.Strategy) *userinfo.DefaultUser {
		u := userinfo.NewDefaultUser("alice", "random", []string{"devs", userinfo.HumanGroup}, nil)
		u.Subject = userinfo.Subject{Issuer: "idp", ID: "a-" + string(strategy)}
		return userinfo.NewHumanUser(u)
	}

	for _, strategy := range []storage.Strategy{storage.StrategyBasic, storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC} {
		t.Run(string(strategy), func(t *testing.T) {
			api, rc := newStoreAPI(t, nil)
			issued, err := exactGenerator(t, rc, nil).Generate(strategy, person(strategy))
			require.NoError(t, err)
			sec := readBack(api.stored[issued.Secret.Name])
			assert.ElementsMatch(t, []string{"devs", userinfo.HumanGroup}, storage.SplitGroups(sec.Annotations[storage.GroupsAnnotation]))
		})
	}

	t.Run("serviceaccount", func(t *testing.T) {
		api, rc := newStoreAPI(t, nil)
		u := &userinfo.DefaultUser{Name: "svc", ID: "1", Groups: []string{"devs", userinfo.HumanGroup},
			Subject: userinfo.Subject{Issuer: "ns", ID: "svc"}}
		_, err := exactGenerator(t, rc, nil).Generate(storage.StrategyServiceAccount, u)
		require.ErrorContains(t, err, "marks a person's sign-in")
		assert.Empty(t, api.written)
	})

	t.Run("step-up", func(t *testing.T) {
		api, rc := newStoreAPI(t, nil)
		up := userinfo.NewStepUpUser(userinfo.NewDefaultUser("alice", "random", []string{"devs"}, nil), 2)
		up.Subject = userinfo.Subject{Issuer: "idp", ID: "a"}
		issued, err := exactGenerator(t, rc, nil).GenerateStepUp(storage.StrategyOIDC, up, 15*time.Minute)
		require.NoError(t, err)
		sec := readBack(api.stored[issued.Secret.Name])
		assert.ElementsMatch(t, []string{"devs", userinfo.HumanGroup, "krateo:loa:2"}, storage.SplitGroups(sec.Annotations[storage.GroupsAnnotation]))
	})
}

// A delegated identity is refused for the marker whether it was built around
// userinfo's guard (a raw identity) or through it (dropped, so reported): the
// delegate route strips the person token's marker before it gets here.
func TestGenerateDelegatedRefusesTheHumanMarker(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	api, rc := newStoreAPI(t, nil)
	gen := legacyGenerator(t, rc)

	raw := &userinfo.DefaultUser{Name: "alice", ID: "1", Groups: []string{"devs", userinfo.HumanGroup}}
	_, err := gen.GenerateDelegated(storage.StrategyOIDC, raw, "dispatcher", "c", time.Minute)
	require.ErrorContains(t, err, "marks a person's sign-in")

	_, err = gen.GenerateDelegated(storage.StrategyOIDC, userAs("alice", "kc", "a", "devs", userinfo.HumanGroup), "dispatcher", "c", time.Minute)
	require.Error(t, err)
	assert.Empty(t, api.written)
}
