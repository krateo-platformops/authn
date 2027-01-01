package main

import (
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/routes/delegate"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var onePolicy = []string{
	"delegation.policies[0].name=incident-analysis",
	"delegation.policies[0].callers.usernames[0]=alert-provider",
	"delegation.policies[0].groupPrefix=krateo:incident-analysis:",
	"delegation.policies[0].namespaces[0]=tenant-.*",
	"delegation.policies[0].audience=krateo-incident-analysis",
	"delegation.policies[0].ttl=30m",
	"delegation.reservedPrefixes[0]=krateo:incident-analysis:",
}

// The chart default is the empty list: no ConfigMap, no mount, no key, and no
// new right. Nothing changes for an install that declares no policy.
//
// okf-feature: namespace-delegation
func TestChartDelegationPoliciesAreOffByDefault(t *testing.T) {
	out, err := renderChart(t)
	require.NoError(t, err, out)
	assert.NotContains(t, out, "delegation-policies")
	assert.NotContains(t, out, "AUTHN_DELEGATION_POLICIES_FILE")
	for _, d := range docs(t, out) {
		if kind, name, _ := meta(d); kind == "ClusterRole" && !strings.Contains(name, "-group-") {
			for _, r := range d["rules"].([]any) {
				rule := r.(map[string]any)
				if res, _ := rule["resources"].([]any); len(res) == 1 && res[0] == "namespaces" {
					assert.NotNil(t, rule["resourceNames"], "authn reads only its own namespace unless a policy is declared")
				}
			}
		}
	}
}

// A declared policy renders a ConfigMap authn's own parser accepts, mounts it,
// names it in the env, and adds the one right it needs: get on namespaces.
//
// okf-feature: namespace-delegation
func TestChartDelegationPoliciesRender(t *testing.T) {
	out, err := renderChart(t, onePolicy...)
	require.NoError(t, err, out)
	assert.Contains(t, out, "AUTHN_DELEGATION_POLICIES_FILE: /etc/authn/delegation/policies.json")
	assert.Contains(t, out, "mountPath: /etc/authn/delegation")
	assert.Contains(t, out, "checksum/delegation-policies")

	var configMaps, namespaceGets int
	for _, d := range docs(t, out) {
		kind, name, _ := meta(d)
		switch {
		case kind == "ConfigMap" && strings.HasSuffix(name, "-delegation-policies"):
			configMaps++
			cfg, err := delegate.ParsePolicies([]byte(d["data"].(map[string]any)["policies.json"].(string)))
			require.NoError(t, err)
			require.Len(t, cfg.Policies, 1)
			assert.Equal(t, "krateo:incident-analysis:", cfg.Policies[0].GroupPrefix)
			assert.Equal(t, []string{"alert-provider"}, cfg.Policies[0].Callers.Usernames)
			assert.Equal(t, "krateo-incident-analysis", cfg.Policies[0].Audience)
			assert.Equal(t, 30*time.Minute, cfg.Policies[0].MaxTTL())
			assert.Equal(t, []string{"krateo:incident-analysis:"}, cfg.Prefixes())
			assert.Equal(t, delegate.RateLimit{PerMinute: 30, Burst: 10}, cfg.RateLimit, "the chart's documented defaults")
			assert.True(t, cfg.Policies[0].AllowsNamespace("tenant-a"))
			assert.False(t, cfg.Policies[0].AllowsNamespace("kube-system"))
		case kind == "ClusterRole":
			for _, r := range d["rules"].([]any) {
				rule := r.(map[string]any)
				if res, _ := rule["resources"].([]any); len(res) == 1 && res[0] == "namespaces" && rule["resourceNames"] == nil {
					namespaceGets++
					assert.Equal(t, []any{"get"}, rule["verbs"], "get, no list or watch")
				}
			}
		}
	}
	assert.Equal(t, 1, configMaps)
	assert.Equal(t, 1, namespaceGets)
}

// What can't work or would loosen a policy is refused at render.
func TestChartDelegationPoliciesRefuseWhatCantWork(t *testing.T) {
	_, err := renderChart(t, "env.AUTHN_DELEGATION_POLICIES_FILE=/x")
	assert.Error(t, err, "the env key is rendered from the values")

	without := func(prefix string) []string {
		var out []string
		for _, s := range onePolicy {
			if !strings.HasPrefix(s, prefix) {
				out = append(out, s)
			}
		}
		return out
	}
	_, err = renderChart(t, without("delegation.policies[0].callers")...)
	assert.Error(t, err, "a policy no one may use fails the schema")
	_, err = renderChart(t, without("delegation.policies[0].namespaces")...)
	assert.Error(t, err, "a policy with no namespace fails the schema")
	_, err = renderChart(t, without("delegation.policies[0].groupPrefix")...)
	assert.Error(t, err, "a policy with no prefix fails the schema")
	_, err = renderChart(t, append(without("delegation.policies[0].name"), "delegation.policies[0].name=Not_A_Label")...)
	assert.Error(t, err, "a name that isn't a DNS-1123 label fails the schema")
}

// A prefix stays reserved with no policy at all: the file is rendered for it
// alone, with no namespaces right.
func TestChartDelegationReservedPrefixesStandAlone(t *testing.T) {
	out, err := renderChart(t, "delegation.reservedPrefixes[0]=krateo:incident-analysis:")
	require.NoError(t, err, out)
	assert.Contains(t, out, "AUTHN_DELEGATION_POLICIES_FILE")
	for _, d := range docs(t, out) {
		kind, name, _ := meta(d)
		if kind == "ConfigMap" && strings.HasSuffix(name, "-delegation-policies") {
			cfg, err := delegate.ParsePolicies([]byte(d["data"].(map[string]any)["policies.json"].(string)))
			require.NoError(t, err)
			assert.Equal(t, []string{"krateo:incident-analysis:"}, cfg.Prefixes())
			assert.Empty(t, cfg.Policies)
		}
	}
}

// F2, F3, F4 at the schema: no audience, callers.groups, or a bad rate.
func TestChartDelegationRefusesLooseSettings(t *testing.T) {
	without := func(prefix string) []string {
		var out []string
		for _, s := range onePolicy {
			if !strings.HasPrefix(s, prefix) {
				out = append(out, s)
			}
		}
		return out
	}
	_, err := renderChart(t, without("delegation.policies[0].audience")...)
	assert.Error(t, err, "a policy with no audience fails the schema")
	_, err = renderChart(t, append(append([]string{}, onePolicy...), "delegation.policies[0].callers.groups[0]=krateo:agents")...)
	assert.Error(t, err, "callers.groups is gone")
	_, err = renderChart(t, append(append([]string{}, onePolicy...), "delegation.rateLimit.perMinute=0")...)
	assert.Error(t, err, "a rate of zero fails the schema")
	// A policy whose prefix isn't reserved renders, and authn refuses to start with it: the parser says so.
	out, err := renderChart(t, without("delegation.reservedPrefixes")...)
	require.NoError(t, err, out)
	for _, d := range docs(t, out) {
		if kind, name, _ := meta(d); kind == "ConfigMap" && strings.HasSuffix(name, "-delegation-policies") {
			_, err := delegate.ParsePolicies([]byte(d["data"].(map[string]any)["policies.json"].(string)))
			assert.Error(t, err)
		}
	}
}

// The schema refuses a groupPrefix that isn't krateo:<name>: (it could build an
// existing group's name), in the policy and in reservedPrefixes, and a ttl of
// zero, which authn would refuse at start.
func TestChartDelegationRefusesLoosePrefixAndZeroTTL(t *testing.T) {
	with := func(kv ...string) []string {
		out := []string{}
		for _, s := range onePolicy {
			keep := true
			for _, k := range kv {
				if strings.HasPrefix(k, strings.SplitN(s, "=", 2)[0]+"=") {
					keep = false
				}
			}
			if keep {
				out = append(out, s)
			}
		}
		return append(out, kv...)
	}
	out, err := renderChart(t, with()...)
	require.NoError(t, err, "control: the one policy renders")
	require.NotEmpty(t, out)
	for _, bad := range []string{"cluster-", "acme:ia:", "krateo:ia", "krateo:a:b:", "krateo:IA:"} {
		_, err = renderChart(t, with("delegation.policies[0].groupPrefix="+bad)...)
		assert.Error(t, err, "groupPrefix %q fails the schema", bad)
		_, err = renderChart(t, with("delegation.reservedPrefixes[0]="+bad)...)
		assert.Error(t, err, "reservedPrefixes entry %q fails the schema", bad)
	}
	for _, ttl := range []string{"0s", "0", "0m", "0.0s", "0s0m"} {
		_, err = renderChart(t, with("delegation.policies[0].ttl="+ttl)...)
		assert.Error(t, err, "ttl %q fails the schema", ttl)
	}
	for _, ttl := range []string{"30m", "1h30m", "0.5s", "10m0s"} {
		_, err = renderChart(t, with("delegation.policies[0].ttl="+ttl)...)
		assert.NoError(t, err, "ttl %q renders", ttl)
	}
}

// delegation.reuseMinRemaining reaches authn only when it is set: without it the
// ConfigMap, and so its checksum, is what it was.
func TestChartDelegationReuseMinRemaining(t *testing.T) {
	const key = "AUTHN_DELEGATION_REUSE_MIN_REMAINING"
	plain, err := renderChart(t)
	require.NoError(t, err, plain)
	assert.NotContains(t, plain, key)
	for _, off := range []string{"delegation=null", "delegation.reuseMinRemaining=null", "delegation.reuseMinRemaining="} {
		out, err := renderChart(t, off)
		require.NoError(t, err, out)
		assert.Equal(t, plain, out, off)
	}
	// The schema lets through only what authn starts with.
	for _, good := range []string{"60s", "90s", "899s", "1m", "5m", "14m"} {
		out, err := renderChart(t, "delegation.reuseMinRemaining="+good)
		require.NoError(t, err, out)
		assert.Contains(t, out, key+`: "`+good+`"`)
		assert.NotContains(t, out, "delegation-policies", "it is no policy")
		_, err = delegate.ParseReuseMinRemaining(good)
		assert.NoError(t, err, good)
	}
	for _, bad := range []string{"0s", "0m", "59s", "900s", "15m", "1h", "5", "-5m", "5m30"} {
		_, err := renderChart(t, "delegation.reuseMinRemaining="+bad)
		assert.Error(t, err, bad)
	}
	out, err := renderChart(t, "env."+key+"=5m")
	require.Error(t, err)
	assert.Contains(t, out, "set delegation.reuseMinRemaining instead")
}

// The setting reaches the exchange, on both listeners (delegateOptions).
func TestDelegationReuseMinRemainingReachesTheRoute(t *testing.T) {
	assert.Equal(t, 5*time.Minute, delegateOptions(routeOptions{ReuseMinRemaining: 5 * time.Minute}).ReuseMinRemaining)
	assert.Zero(t, delegateOptions(routeOptions{}).ReuseMinRemaining)
}
