package config_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	kubeconfig "github.com/krateo-platformops/authn/internal/helpers/kube/config"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/configtest/realgen"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/krateo-platformops/authn/internal/helpers/kube/util"
	"github.com/krateo-platformops/authn/internal/helpers/userinfo"
	"github.com/krateo-platformops/authn/internal/status"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func names(t *testing.T, requireFullPath bool, reserved ...string) kubeconfig.GroupNames {
	t.Helper()
	n, err := kubeconfig.NewGroupNames(reserved, requireFullPath)
	require.NoError(t, err)
	return n
}

func requireGroupName(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	assert.Equal(t, kubeconfig.RefusalReservedGroup, kubeconfig.RefusalOf(err), "refused as a reserved group name: %v", err)
	st := status.FromError(err)
	assert.Equal(t, http.StatusForbidden, st.Code)
	require.NotEmpty(t, st.Details.Causes)
	assert.Equal(t, status.CauseGroupNameNotAllowed, st.Details.Causes[0].Type)
	for _, secret := range []string{"viewers", "ops:", "tenant"} {
		assert.NotContains(t, err.Error(), secret, "the refusal names no group")
	}
}

var everyStrategy = []storage.Strategy{storage.StrategyBasic, storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC, storage.StrategyServiceAccount}

// The reserved list refuses an exact name and a prefix in every sign-in
// method, with or without the slash a full-path group has, and only those.
func TestReservedListIsRefusedInEveryMethod(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	n := names(t, false, "viewers", "ops:")
	for _, strategy := range everyStrategy {
		for _, tc := range []struct {
			name   string
			groups []string
			refuse bool
		}{
			{"exact", []string{"devs", "viewers"}, true},
			{"a full-path group, a bare entry", []string{"/viewers"}, false},
			{"prefix", []string{"ops:team"}, true},
			{"the prefix itself", []string{"ops:"}, true},
			{"a full-path prefix match, a bare prefix", []string{"/ops:team"}, false},
			{"another letter case", []string{"Viewers", "OPS:team"}, false},
			{"contains it", []string{"x-viewers", "viewers-x", "xops:team", "/team/ops:x", "/team/viewers"}, false},
			{"two slashes", []string{"//viewers"}, false},
			{"nothing reserved", []string{"devs", "/devs"}, false},
		} {
			t.Run(string(strategy)+"/"+tc.name, func(t *testing.T) {
				gen := realgen.NewWith(t, n)
				_, err := gen.Generate(strategy, person("alice", tc.groups...))
				if !tc.refuse {
					require.NoError(t, err)
					assert.Equal(t, 1, gen.CSRs())
					return
				}
				requireGroupName(t, err)
				assert.Zero(t, gen.CSRs(), "no certificate was minted")
				assert.Empty(t, gen.Stored(), "no Secret was written")
			})
		}
	}
}

// The step-up, an ordinary delegation of an authn token, and an exchange of an
// identity provider's token are refused the same way; the scoped delegated
// identity's own group is not, whatever the list holds.
func TestReservedListOnStepUpAndDelegation(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	n := names(t, false, "viewers", "ops:")
	t.Run("step-up", func(t *testing.T) {
		gen := realgen.NewWith(t, n)
		_, err := gen.GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(person("alice", "viewers"), 2), 15*time.Minute)
		requireGroupName(t, err)
		assert.Zero(t, gen.CSRs())
		_, err = gen.GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(person("alice", "devs"), 2), 15*time.Minute)
		require.NoError(t, err, "control: the step-up's own krateo:loa: group is exempt")
	})
	t.Run("delegation of authn's own token", func(t *testing.T) {
		gen := realgen.NewWith(t, n)
		_, err := gen.GenerateDelegated(storage.StrategyOIDC, person("alice", "devs", "ops:team"), "dispatcher", "c", time.Minute)
		requireGroupName(t, err)
		assert.Zero(t, gen.CSRs())
		_, err = gen.GenerateDelegated(storage.StrategyOIDC, userinfo.NewDelegatedUser(person("alice", "devs")), "dispatcher", "c", time.Minute)
		require.NoError(t, err)
	})
	t.Run("exchange of an identity provider's token", func(t *testing.T) {
		_, err := kubeconfig.VouchForExchange(t.Context(), nil, storage.Naming{}, n, zerolog.Nop(), storage.StrategyOIDC, person("alice", "viewers"))
		requireGroupName(t, err)
	})
	t.Run("the scoped identity keeps working", func(t *testing.T) {
		// The list reserves a prefix the policy's group is under: the policy's
		// own group is vetted by its prefix, never by the list.
		gen := realgen.NewWith(t, names(t, true, "krateo:incident-analysis:"), delegPrefix)
		u := userinfo.NewDelegatedUser(userinfo.NewDefaultUser(userinfo.ScopedUsername("incident-analysis", "tenant-a"), "", []string{delegGroup}, nil))
		_, err := gen.GenerateDelegated(storage.StrategyServiceAccount, u, "alert-provider", "", 10*time.Minute, kubeconfig.ScopedDelegation(delegGroup))
		require.NoError(t, err)
	})
}

// kubeadm: is Kubernetes' own: an identity source may not assert one, an
// administrator-provisioned identity may unless the list names it.
func TestKubeadmIsBuiltInForIdentitySources(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, group := range []string{"kubeadm:cluster-admins", "/kubeadm:cluster-admins"} {
		for _, strategy := range everyStrategy {
			t.Run(string(strategy)+group, func(t *testing.T) {
				gen := realgen.NewWith(t, names(t, false))
				_, err := gen.Generate(strategy, person("alice", "devs", group))
				switch strategy {
				case storage.StrategyBasic, storage.StrategyServiceAccount:
					require.NoError(t, err, "administrator-provisioned")
					listed := realgen.NewWith(t, names(t, false, "kubeadm:", "/kubeadm:"))
					_, err = listed.Generate(strategy, person("alice", group))
					requireGroupName(t, err)
				default:
					requireGroupName(t, err)
					assert.Zero(t, gen.CSRs())
					assert.Empty(t, gen.Stored())
				}
			})
		}
	}
	t.Run("a look-alike passes", func(t *testing.T) {
		gen := realgen.NewWith(t, names(t, false))
		_, err := gen.Generate(storage.StrategyOIDC, person("alice", "kubeadm", "xkubeadm:a", "/team/kubeadm:a"))
		require.NoError(t, err)
	})
}

// authn's own group is built in for identity sources, with or without a slash;
// an administrator-provisioned identity keeps it, and a look-alike passes.
func TestSelfGroupIsBuiltInForIdentitySources(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	for _, group := range []string{kubeconfig.SelfGroup, "/" + kubeconfig.SelfGroup} {
		for _, strategy := range everyStrategy {
			gen := realgen.NewWith(t, names(t, false))
			_, err := gen.Generate(strategy, person("alice", "devs", group))
			// "/authn" is compared verbatim: the chart binds "authn", which it never matches.
			if group != kubeconfig.SelfGroup || strategy == storage.StrategyBasic || strategy == storage.StrategyServiceAccount {
				require.NoError(t, err, string(strategy)+group)
				continue
			}
			requireGroupName(t, err)
			assert.Zero(t, gen.CSRs())
			assert.Empty(t, gen.Stored())
		}
	}
	_, err := realgen.NewWith(t, names(t, false)).Generate(storage.StrategyOIDC, person("alice", "Authn", "authn-ops", "/team/authn"))
	require.NoError(t, err)
}

// With requireFullPath, a group an identity source sends needs its leading
// slash; authn's own markers and administrator-provisioned identities don't.
func TestRequireFullPath(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	n := names(t, true)
	for _, strategy := range []storage.Strategy{storage.StrategyLDAP, storage.StrategyOAuth, storage.StrategyOIDC} {
		t.Run(string(strategy), func(t *testing.T) {
			gen := realgen.NewWith(t, n)
			_, err := gen.Generate(strategy, person("alice", "/devs", "devs"))
			requireGroupName(t, err)
			assert.Zero(t, gen.CSRs())
			assert.Empty(t, gen.Stored())
			_, err = gen.Generate(strategy, person("alice", "/devs", "/team/sre"))
			require.NoError(t, err, "control: full paths")
		})
	}
	t.Run("authn's markers are exempt", func(t *testing.T) {
		gen := realgen.NewWith(t, n)
		_, err := gen.GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(person("alice", "/devs"), 2), 15*time.Minute)
		require.NoError(t, err)
		human := userinfo.NewHumanUser(person("alice", "/devs"))
		_, err = gen.Generate(storage.StrategyOIDC, human)
		require.NoError(t, err)
		assert.Contains(t, human.GetGroups(), userinfo.HumanGroup)
	})
	t.Run("provisioned identities need no slash", func(t *testing.T) {
		gen := realgen.NewWith(t, n)
		for _, s := range []storage.Strategy{storage.StrategyBasic, storage.StrategyServiceAccount} {
			_, err := gen.Generate(s, person("alice", "devs"))
			require.NoError(t, err)
		}
	})
	t.Run("off by default", func(t *testing.T) {
		_, err := realgen.NewWith(t, names(t, false)).Generate(storage.StrategyOIDC, person("alice", "devs"))
		require.NoError(t, err)
	})
	t.Run("a delegation of an identity source's token", func(t *testing.T) {
		gen := realgen.NewWith(t, n)
		_, err := gen.GenerateDelegated(storage.StrategyOIDC, person("alice", "devs"), "dispatcher", "c", time.Minute)
		requireGroupName(t, err)
		_, err = kubeconfig.VouchForExchange(t.Context(), nil, storage.Naming{}, n, zerolog.Nop(), storage.StrategyOIDC, person("alice", "devs"))
		requireGroupName(t, err)
	})
}

// The system: and krateo: checks keep their own refusals ahead of the list.
func TestBuiltInRefusalsComeFirst(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	gen := realgen.NewWith(t, names(t, true, "system:", "krateo:"))
	_, err := gen.Generate(storage.StrategyOIDC, person("alice", "system:masters"))
	assert.Equal(t, kubeconfig.RefusalSystemGroup, kubeconfig.RefusalOf(err))
	_, err = gen.Generate(storage.StrategyOIDC, person("alice", "krateo:services"))
	assert.Equal(t, kubeconfig.RefusalPlatformGroup, kubeconfig.RefusalOf(err))
}

// The list's entries are compared verbatim with the groups, no slash trimmed on
// either side: a binding for "viewers" is never matched by "/viewers".
func TestReservedEntriesAreVerbatim(t *testing.T) {
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	n := names(t, false, "/viewers", "/ops:")
	for _, strategy := range everyStrategy {
		for group, refused := range map[string]bool{
			"/viewers": true, "/ops:x": true, "/ops:": true,
			"viewers": false, "ops:x": false, "//viewers": false, "/team/viewers": false, "/Viewers": false,
		} {
			_, err := realgen.NewWith(t, n).Generate(strategy, person("alice", group))
			if refused {
				requireGroupName(t, err)
			} else {
				require.NoError(t, err, string(strategy)+group)
			}
		}
	}
	// The built-in kubeadm: prefix keeps the one trimmed slash, as system: and krateo: do.
	_, err := realgen.NewWith(t, n).Generate(storage.StrategyOIDC, person("alice", "/kubeadm:x"))
	requireGroupName(t, err)
}

func TestReservedEntriesAreValidated(t *testing.T) {
	for name, entry := range map[string]string{
		"empty": "", "spaces": "  ", "leading space": " ops:", "trailing space": "ops: ",
		"newline": "ops:\n", "tab inside": "a\tb", "lone colon": ":", "lone slash": "/", "slash colon": "/:",
	} {
		_, err := kubeconfig.NewGroupNames([]string{"viewers", entry}, false)
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "entry 2", name)
		assert.NotContains(t, err.Error(), strings.TrimSpace(entry)+"x", name)
	}
	n, err := kubeconfig.NewGroupNames([]string{"/viewers", "Domain Admins", "ops:", "system:masters", "krateo:loa:", "viewers"}, false)
	require.NoError(t, err, "a name with an inner space, a leading slash and a duplicate are fine")
	gen := realgen.NewWith(t, n)
	t.Setenv(util.NamespaceEnvVar, "krateo-system")
	_, err = gen.Generate(storage.StrategyBasic, person("alice", "Domain Admins"))
	requireGroupName(t, err)
	_, err = gen.Generate(storage.StrategyBasic, person("alice", "viewers"))
	requireGroupName(t, err)
	_, err = gen.GenerateStepUp(storage.StrategyOIDC, userinfo.NewStepUpUser(person("alice", "devs"), 2), 15*time.Minute)
	require.NoError(t, err, "an entry under krateo:loa: is harmless: authn's marker is exempt")
}
