package main

import (
	"strings"
	"testing"
	"time"

	"github.com/krateo-platformops/authn/internal/routes/exchange"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Off by default: nothing for the audience exchange is rendered.
func TestChartAudienceExchangeIsOffByDefault(t *testing.T) {
	out, err := renderChart(t)
	require.NoError(t, err, out)
	assert.NotContains(t, out, "audience-exchange")
	assert.NotContains(t, out, "AUTHN_AUDIENCE_EXCHANGE_FILE")
}

// One entry renders a ConfigMap authn's own parser accepts, mounts it, names
// it in the env and rolls the pod when it changes.
func TestChartAudienceExchangeRenders(t *testing.T) {
	out, err := renderChart(t, "audienceExchange.audiences[0].audience=krateo-replay",
		"audienceExchange.audiences[0].ttl=3m", "audienceExchange.audiences[0].stepUpMaxAge=2m")
	require.NoError(t, err, out)
	assert.Contains(t, out, "AUTHN_AUDIENCE_EXCHANGE_FILE: /etc/authn/audience-exchange/audiences.json")
	assert.Contains(t, out, "mountPath: /etc/authn/audience-exchange")
	assert.Contains(t, out, "checksum/audience-exchange")

	var configMaps int
	for _, d := range docs(t, out) {
		if kind, name, _ := meta(d); kind == "ConfigMap" && strings.HasSuffix(name, "-audience-exchange") {
			configMaps++
			cfg, err := exchange.ParseConfig([]byte(d["data"].(map[string]any)["audiences.json"].(string)))
			require.NoError(t, err)
			assert.Equal(t, []exchange.Audience{{Audience: "krateo-replay", TTL: 3 * time.Minute, StepUpMaxAge: 2 * time.Minute}}, cfg.Audiences)
		}
	}
	assert.Equal(t, 1, configMaps)

	// The defaults are authn's, not the chart's: an entry with the name only renders and parses.
	out, err = renderChart(t, "audienceExchange.audiences[0].audience=krateo-replay")
	require.NoError(t, err, out)
	assert.NotContains(t, out, "ttl")

	// A change rolls the pod: the checksum differs.
	out2, err := renderChart(t, "audienceExchange.audiences[0].audience=krateo-other")
	require.NoError(t, err)
	assert.NotEqual(t, checksumOf(t, out), checksumOf(t, out2))
}

func checksumOf(t *testing.T, out string) string {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "checksum/audience-exchange:") {
			return l
		}
	}
	t.Fatal("no checksum/audience-exchange annotation")
	return ""
}

// The schema refuses what it can express: whitespace, a missing audience, a
// ttl that is no duration, an unknown key. The reserved audience and the 15m
// bound are authn's startup check (TestParseConfigRefuses).
func TestChartAudienceExchangeSchema(t *testing.T) {
	for name, sets := range map[string][]string{
		"whitespace":      {"audienceExchange.audiences[0].audience=a b"},
		"no audience":     {"audienceExchange.audiences[0].ttl=1m"},
		"ttl not a time":  {"audienceExchange.audiences[0].audience=a", "audienceExchange.audiences[0].ttl=soon"},
		"unknown key":     {"audienceExchange.audiences[0].audience=a", "audienceExchange.audiences[0].extra=1"},
		"unknown section": {"audienceExchange.other=1"},
	} {
		_, err := renderChart(t, sets...)
		assert.Error(t, err, name)
	}
	_, err := renderChart(t, "audienceExchange.audiences[0].audience=a")
	assert.NoError(t, err, "control")
}

// A hand-set env key would collide with the rendered one.
func TestChartAudienceExchangeRefusesTheEnvKey(t *testing.T) {
	_, err := renderChart(t, "env.AUTHN_AUDIENCE_EXCHANGE_FILE=/x")
	assert.Error(t, err)
}
