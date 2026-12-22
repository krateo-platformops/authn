package config_test

import (
	"net/http"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	delegPrefix = "krateo:incident-analysis:"
	delegGroup  = delegPrefix + "tenant-a"
)

func person(name string, groups ...string) *userinfo.DefaultUser {
	u := userinfo.NewDefaultUser(name, "random", groups, nil)
	u.Subject = userinfo.Subject{Issuer: "idp", ID: "sub-" + name}
	return u
}

func requireReserved(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	assert.Equal(t, kubeconfig.RefusalPlatformGroup, kubeconfig.RefusalOf(err), "refused as a reserved group, not as anything else: %v", err)
	st := status.FromError(err)
	assert.Equal(t, http.StatusForbidden, st.Code)
	require.NotEmpty(t, st.Details.Causes)
	assert.Equal(t, status.CauseReservedGroupNotAllowed, st.Details.Causes[0].Type)
	assert.NotContains(t, err.Error(), "tenant-a", "the refusal names no group")
}

// A group under a delegation policy's prefix is refused on every strategy and
// every kind of credential the generator issues, before anything is minted
// or stored. The prefix is refused whether or not it starts with krateo:, and
// whether the identity source or the platform's own provisioning asserts it.
func TestReservedPrefixIsRefusedOnEveryStrategy(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, strategy := range []storage.Strategy{storage.StrategyBasic, storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC, storage.StrategyServiceAccount} {
		for _, groups := range [][]string{{delegGroup}, {"devs", delegGroup}, {delegPrefix}, {delegPrefix + "x:y"}} {
			t.Run(string(strategy)+"/"+groups[len(groups)-1], func(t *testing.T) {
				gen := realgen.New(t, delegPrefix)
				_, err := gen.Generate(strategy, person("alice", groups...))
				requireReserved(t, err)
				assert.Zero(t, gen.CSRs(), "no certificate was minted")
				assert.Empty(t, gen.Stored(), "no Secret was written")
			})
		}
	}
	t.Run("a prefix that doesn't start with krateo:", func(t *testing.T) {
		gen := realgen.New(t, "acme:tenant:")
		_, err := gen.Generate(storage.StrategyOIDC, person("alice", "acme:tenant:a"))
		requireReserved(t, err)
		// Without the policy, the same group is an ordinary one.
		open := realgen.New(t)
		_, err = open.Generate(storage.StrategyOIDC, person("alice", "acme:tenant:a"))
		require.NoError(t, err)
	})
	t.Run("an identity source's krateo: group is refused as ours first", func(t *testing.T) {
		gen := realgen.New(t, delegPrefix)
		_, err := gen.Generate(storage.StrategyOIDC, person("alice", delegGroup))
		assert.Equal(t, kubeconfig.RefusalPlatformGroup, kubeconfig.RefusalOf(err), "not platform_group")
	})
	t.Run("a step-up", func(t *testing.T) {
		gen := realgen.New(t, delegPrefix)
		up := userinfo.NewStepUpUser(person("alice", "devs", delegGroup), 2)
		_, err := gen.GenerateStepUp(storage.StrategyOIDC, up, 15*time.Minute)
		requireReserved(t, err)
		assert.Zero(t, gen.CSRs())
	})
	t.Run("an ordinary delegation, of a token that holds the group", func(t *testing.T) {
		gen := realgen.New(t, delegPrefix)
		_, err := gen.GenerateDelegated(storage.StrategyOIDC, person("alice", "devs", delegGroup), "dispatcher", "c", time.Minute)
		requireReserved(t, err)
		assert.Zero(t, gen.CSRs())
	})
	t.Run("a raw identity built around userinfo", func(t *testing.T) {
		gen := realgen.New(t, delegPrefix)
		raw := &userinfo.DefaultUser{Name: "svc", ID: "1", Groups: []string{delegGroup}, Subject: userinfo.Subject{Issuer: "ns", ID: "svc"}}
		_, err := gen.Generate(storage.StrategyServiceAccount, raw)
		requireReserved(t, err)
	})
}

// The prefix is a prefix: a group that merely resembles it, and every group
// when no policy is declared (the default), is issued as before.
func TestReservedPrefixTouchesNothingElse(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	gen := realgen.New(t, delegPrefix)
	for _, g := range []string{"krateo:incident-analysis", "krateo:incident-analyst:tenant-a", "x" + delegGroup, "krateo:services"} {
		_, err := gen.Generate(storage.StrategyBasic, person("alice", "devs", g))
		require.NoError(t, err, g)
	}

	none := realgen.New(t)
	_, err := none.Generate(storage.StrategyBasic, person("alice", delegGroup))
	require.NoError(t, err, "no policy declared: nothing is reserved")
}

// A delegated-identity username is issued on no path but the scoped one, with
// or without a policy declared.
func TestScopedUsernameIsRefusedEverywhereElse(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	name := userinfo.ScopedUsername("incident-analysis", "tenant-a")
	for _, prefixes := range [][]string{nil, {delegPrefix}} {
		gen := realgen.New(t, prefixes...)
		for _, s := range []storage.Strategy{storage.StrategyBasic, storage.StrategyOIDC, storage.StrategyServiceAccount} {
			_, err := gen.Generate(s, person(name, "devs"))
			requireReserved(t, err)
		}
		_, err := gen.GenerateDelegated(storage.StrategyOIDC, person(name, "devs"), "dispatcher", "c", time.Minute)
		requireReserved(t, err)
		assert.Zero(t, gen.CSRs())
	}
}

// The one way to hold the group: ScopedDelegation, a delegated username and
// exactly that one group. Anything else about it is a failure, never an
// identity with more.
func TestScopedDelegationIsTheOnlyExemption(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	name := userinfo.ScopedUsername("incident-analysis", "tenant-a")
	scoped := func(g *realgen.Gen, u *userinfo.DefaultUser, group string) error {
		// As the route builds it: with authn's delegated marker, once.
		u = userinfo.NewDelegatedUser(u)
		_, err := g.GenerateDelegated(storage.StrategyServiceAccount, u, "alert-provider", "", 10*time.Minute, kubeconfig.ScopedDelegation(group))
		return err
	}

	gen := realgen.New(t, delegPrefix)
	require.NoError(t, scoped(gen, userinfo.NewDefaultUser(name, "", []string{delegGroup}, nil), delegGroup))
	assert.Equal(t, 1, gen.CSRs())

	for name, tc := range map[string]struct {
		prefixes []string
		user     *userinfo.DefaultUser
		group    string
	}{
		"an extra group":               {[]string{delegPrefix}, userinfo.NewDefaultUser(name, "", []string{delegGroup, "devs"}, nil), delegGroup},
		"no group":                     {[]string{delegPrefix}, userinfo.NewDefaultUser(name, "", nil, nil), delegGroup},
		"another group than declared":  {[]string{delegPrefix}, userinfo.NewDefaultUser(name, "", []string{delegPrefix + "tenant-b"}, nil), delegGroup},
		"a real user's name":           {[]string{delegPrefix}, userinfo.NewDefaultUser("alice", "", []string{delegGroup}, nil), delegGroup},
		"a group outside every prefix": {[]string{delegPrefix}, userinfo.NewDefaultUser(name, "", []string{"devs"}, nil), "devs"},
		"a generator with no policy":   {nil, userinfo.NewDefaultUser(name, "", []string{delegGroup}, nil), delegGroup},
		"a prefix of another policy":   {[]string{"acme:other:"}, userinfo.NewDefaultUser(name, "", []string{delegGroup}, nil), delegGroup},
	} {
		t.Run(name, func(t *testing.T) {
			g := realgen.New(t, tc.prefixes...)
			err := scoped(g, tc.user, tc.group)
			require.Error(t, err)
			assert.Equal(t, http.StatusInternalServerError, status.FromError(err).Code)
			assert.Zero(t, g.CSRs(), "nothing is minted")
		})
	}
}

// krateo:pam: is a built-in: reserved as a group AND as a username on every
// strategy and kind of credential, with no policy and no configuration. A
// look-alike is no one's.
func TestPAMPrefixIsReservedEverywhereByDefault(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, strategy := range []storage.Strategy{storage.StrategyBasic, storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC, storage.StrategyServiceAccount} {
		t.Run(string(strategy), func(t *testing.T) {
			for name, u := range map[string]*userinfo.DefaultUser{
				"a group":    person("alice", "devs", "krateo:pam:ops"),
				"a username": person("krateo:pam:alice", "devs"),
			} {
				gen := realgen.New(t) // nothing configured
				_, err := gen.Generate(strategy, u)
				requireReserved(t, err)
				assert.Zero(t, gen.CSRs(), name)
				assert.Empty(t, gen.Stored(), name)
			}
			ok := realgen.New(t)
			_, err := ok.Generate(strategy, person("krateo-pam-alice", "devs", "pam:ops", "xkrateo:pam:ops"))
			require.NoError(t, err, "control: look-alikes are issued")
		})
	}
	gen := realgen.New(t)
	_, err := gen.GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(person("alice", "krateo:pam:ops"), 2), 15*time.Minute)
	requireReserved(t, err)
	_, err = gen.GenerateDelegated(storage.StrategyOIDC, person("krateo:pam:alice"), "dispatcher", "c", time.Minute)
	requireReserved(t, err)
	// The scoped exemption can't be used to mint a pam group.
	_, err = gen.GenerateDelegated(storage.StrategyServiceAccount, person("krateo:delegated:p:ns", "krateo:pam:ops"), "dispatcher", "", time.Minute, kubeconfig.ScopedDelegation("krateo:pam:ops"))
	require.Error(t, err)
	assert.Zero(t, gen.CSRs())
}

// The scoped identity is one group and authn's delegated marker once: without
// the marker, with it twice or with a second group besides it, it is a failure.
func TestScopedDelegationCarriesTheMarkerOnce(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	name := userinfo.ScopedUsername("incident-analysis", "tenant-a")
	issue := func(gen *realgen.Gen, groups ...string) error {
		u := &userinfo.DefaultUser{Name: name, Groups: groups}
		_, err := gen.GenerateDelegated(storage.StrategyServiceAccount, u, "alert-provider", "", 10*time.Minute, kubeconfig.ScopedDelegation(delegGroup))
		return err
	}
	gen := realgen.New(t, delegPrefix)
	require.NoError(t, issue(gen, delegGroup, userinfo.DelegatedGroup))
	assert.Equal(t, 1, gen.CSRs())
	for name, groups := range map[string][]string{
		"no marker":    {delegGroup},
		"twice":        {delegGroup, userinfo.DelegatedGroup, userinfo.DelegatedGroup},
		"a second one": {delegGroup, "devs", userinfo.DelegatedGroup},
		"only marker":  {userinfo.DelegatedGroup},
	} {
		require.Error(t, issue(gen, groups...), name)
	}
	assert.Equal(t, 1, gen.CSRs(), "nothing more minted")
}
