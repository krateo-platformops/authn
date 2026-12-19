package exchange

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseConfigDefaults(t *testing.T) {
	c, err := ParseConfig([]byte(`{"audiences":[{"audience":"krateo-replay"}]}`))
	require.NoError(t, err)
	assert.Equal(t, []Audience{{Audience: "krateo-replay", TTL: 5 * time.Minute, StepUpMaxAge: 5 * time.Minute}}, c.Audiences)
	assert.Equal(t, DefaultTTL, c.Audiences[0].TTL)

	c, err = ParseConfig([]byte(`{"audiences":[{"audience":"a","ttl":"15m","stepUpMaxAge":"1s"}]}`))
	require.NoError(t, err)
	assert.Equal(t, 15*time.Minute, c.Audiences[0].TTL, "the upper bound is allowed")
	assert.Equal(t, time.Second, c.Audiences[0].StepUpMaxAge)

	c, err = ParseConfig([]byte(`{"audiences":[]}`))
	require.NoError(t, err)
	assert.Empty(t, c.Audiences)
}

func TestParseConfigRefuses(t *testing.T) {
	for name, doc := range map[string]string{
		"empty audience":        `{"audiences":[{"audience":""}]}`,
		"whitespace":            `{"audiences":[{"audience":"a b"}]}`,
		"a tab":                 `{"audiences":[{"audience":"a\tb"}]}`,
		"reserved krateo-pam":   `{"audiences":[{"audience":"krateo-pam"}]}`,
		"reserved among others": `{"audiences":[{"audience":"ok"},{"audience":"krateo-pam"}]}`,
		"duplicate":             `{"audiences":[{"audience":"a"},{"audience":"a"}]}`,
		"ttl zero":              `{"audiences":[{"audience":"a","ttl":"0s"}]}`,
		"ttl negative":          `{"audiences":[{"audience":"a","ttl":"-1m"}]}`,
		"ttl over 15m":          `{"audiences":[{"audience":"a","ttl":"15m1s"}]}`,
		"ttl not a duration":    `{"audiences":[{"audience":"a","ttl":"soon"}]}`,
		"stepUpMaxAge zero":     `{"audiences":[{"audience":"a","stepUpMaxAge":"0s"}]}`,
		"stepUpMaxAge over 15m": `{"audiences":[{"audience":"a","stepUpMaxAge":"16m"}]}`,
		"unknown field":         `{"audiences":[{"audience":"a","ttl":"1m","extra":1}]}`,
		"unknown top-level key": `{"audiences":[],"x":1}`,
		"too long":              `{"audiences":[{"audience":"` + strings.Repeat("a", 254) + `"}]}`,
		"not JSON":              `audiences: []`,
	} {
		_, err := ParseConfig([]byte(doc))
		assert.Error(t, err, name)
	}
	_, err := ParseConfig([]byte(`{"audiences":[{"audience":"krateo-pam-replay"},{"audience":"a","ttl":"1m"}]}`))
	assert.NoError(t, err, "control: a name that only starts like a reserved one is fine")
}

func TestLoadConfig(t *testing.T) {
	c, err := LoadConfig("")
	require.NoError(t, err)
	assert.Empty(t, c.Audiences, "no path declares none")

	p := filepath.Join(t.TempDir(), "audiences.json")
	require.NoError(t, os.WriteFile(p, []byte(`{"audiences":[{"audience":"krateo-replay"}]}`), 0o600))
	c, err = LoadConfig(p)
	require.NoError(t, err)
	assert.Len(t, c.Audiences, 1)

	_, err = LoadConfig(filepath.Join(t.TempDir(), "missing.json"))
	assert.Error(t, err)
	require.NoError(t, os.WriteFile(p, []byte(`{"audiences":[{"audience":"krateo-pam"}]}`), 0o600))
	_, err = LoadConfig(p)
	assert.Error(t, err, "a reserved audience in the file stops startup")
}

func TestReservedIsOneList(t *testing.T) {
	assert.True(t, IsReserved("krateo-pam"))
	assert.False(t, IsReserved("krateo-replay"))
}
