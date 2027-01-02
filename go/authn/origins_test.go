package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// originTable is the lists that authn and its chart both have to accept, and
// those both have to refuse.
func originTable(t *testing.T) (good, bad [][]string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "allowed-origins.json"))
	require.NoError(t, err)
	var table struct{ Good, Bad [][]string }
	require.NoError(t, json.Unmarshal(b, &table))
	require.NotEmpty(t, table.Good)
	require.NotEmpty(t, table.Bad)
	return table.Good, table.Bad
}

// okf-feature: allowed-origins
func TestParseOrigins(t *testing.T) {
	good, bad := originTable(t)
	for _, list := range good {
		got, err := parseOrigins(strings.Join(list, ","))
		require.NoError(t, err, "%q", list)
		if list[0] == "*" {
			assert.Nil(t, got)
			continue
		}
		assert.Equal(t, list, got)
	}
	for _, list := range bad {
		_, err := parseOrigins(strings.Join(list, ","))
		assert.Error(t, err, "%q", list)
		_, err = parseOrigins("https://a.example," + strings.Join(list, ","))
		assert.Error(t, err, "%q after a good one", list)
	}
	for _, any := range []string{"", "  ", " * "} {
		got, err := parseOrigins(any)
		require.NoError(t, err)
		assert.Nil(t, got, "%q", any)
	}
	got, err := parseOrigins(" https://a.example , http://localhost:3000")
	require.NoError(t, err)
	assert.Equal(t, []string{"https://a.example", "http://localhost:3000"}, got)
}

// What a browser at each address is told, on the preflight and on the answer:
// only a listed one is allowed, and credentials never are. The answer itself
// is the same for everybody.
//
// okf-feature: allowed-origins
func TestAllowedOrigins(t *testing.T) {
	public, internal, edge, err := listenerHandlers(testRouteOptions(t), testLogger(), "")
	require.NoError(t, err)
	const listed, second, other = "https://portal.example.com", "http://localhost:3000", "https://other.example.com"
	for name, c := range map[string]struct {
		origins []string
		want    map[string]string
	}{
		"any":    {nil, map[string]string{listed: "*", second: "*", other: "*", "": ""}},
		"listed": {[]string{listed, second}, map[string]string{listed: listed, second: second, other: "", "": "", "null": "", listed + ".evil.example": "", "http://portal.example.com": "", listed + ":8443": ""}},
	} {
		pub, in, ed := wrapListeners(public, internal, edge, true, c.origins...)
		for origin, want := range c.want {
			for listener, h := range map[string]http.Handler{"public": pub, "edge": ed} {
				for _, method := range []string{http.MethodOptions, http.MethodGet} {
					req := httptest.NewRequest(method, "/strategies", nil)
					if origin != "" {
						req.Header.Set("Origin", origin)
					}
					if method == http.MethodOptions {
						req.Header.Set("Access-Control-Request-Method", http.MethodPost)
						req.Header.Set("Access-Control-Request-Headers", "authorization")
					}
					rec := httptest.NewRecorder()
					h.ServeHTTP(rec, req)
					at := strings.Join([]string{name, listener, method, origin}, " ")
					assert.Equal(t, http.StatusOK, rec.Code, at)
					assert.Equal(t, want, rec.Header().Get("Access-Control-Allow-Origin"), at)
					assert.NotContains(t, rec.Header(), "Access-Control-Allow-Credentials", at)
					assert.Contains(t, rec.Header().Values("Vary"), "Origin", at)
					if want == "" {
						for h := range rec.Header() {
							assert.False(t, strings.HasPrefix(h, "Access-Control-"), "%s: %s", at, h)
						}
					}
				}
			}
			assert.Empty(t, preflight(in, "/usernames/check"), "the internal listener has no CORS")
		}
	}
}

// The chart renders the key only for a list of addresses, refuses what authn
// would refuse, and changes nothing by default.
//
// okf-feature: allowed-origins
func TestChartAllowedOrigins(t *testing.T) {
	const key = "AUTHN_CORS_ALLOWED_ORIGINS"
	plain, err := renderChart(t)
	require.NoError(t, err, plain)
	assert.NotContains(t, plain, key)
	for _, any := range []string{"cors.allowedOrigins={*}", "cors.allowedOrigins=null", "cors=null"} {
		out, err := renderChart(t, any)
		require.NoError(t, err, out)
		assert.Equal(t, plain, out, any)
	}
	out, err := renderChartWith(t, []string{"--set-json", "cors.allowedOrigins=[]"})
	require.NoError(t, err, out)
	assert.Equal(t, plain, out, "an empty list")

	set := func(list []string) (string, error) {
		b, err := json.Marshal(list)
		require.NoError(t, err)
		return renderChartWith(t, []string{"--set-json", "cors.allowedOrigins=" + string(b)})
	}
	good, bad := originTable(t)
	for _, list := range good {
		out, err := set(list)
		require.NoError(t, err, out)
		if list[0] == "*" {
			assert.Equal(t, plain, out)
			continue
		}
		data := chartObjects(t, out)["ConfigMap//authn"]["data"].(map[string]any)
		assert.Equal(t, strings.Join(list, ","), data[key])
	}
	for _, list := range bad {
		out, err := set(list)
		assert.Error(t, err, "%q: %s", list, out)
		assert.Contains(t, out, "allowedOrigins", "%q", list)
	}
	for _, set := range [][]string{
		{"env." + key + "=https://a.example"},
		{"cors.allowedOrigins={https://a.example}", "env." + key + "=https://a.example"},
	} {
		out, err := renderChart(t, set...)
		require.Error(t, err, out)
		assert.Contains(t, out, "set cors.allowedOrigins instead")
	}
	out, err = renderChartWith(t, []string{"--set-string", "env.AUTHN_CORS=false"}, "cors.allowedOrigins={https://a.example}")
	require.Error(t, err, out)
	assert.Contains(t, out, "with CORS off no other address may read authn's answers")
}

// The servers main runs get the listed origins, and not any.
//
// okf-feature: allowed-origins
func TestNewListenersAllowsOnlyTheListedOrigins(t *testing.T) {
	// preflight asks as a page at https://portal.example.test.
	for origin, want := range map[string]string{"https://portal.example.test": "https://portal.example.test", "https://a.example": ""} {
		pub, in, ed, err := newListeners(testRouteOptions(t), testLogger(), true, []string{origin}, 8082, 8090, 8092, "", nil)
		require.NoError(t, err)
		assert.Equal(t, want, preflight(pub.Handler, "/strategies"), origin)
		assert.Equal(t, want, preflight(ed.Handler, "/strategies"), origin)
		assert.Empty(t, preflight(in.Handler, "/usernames/check"), origin)
	}
}
