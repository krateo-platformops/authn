package delegate

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

func TestParsePolicies(t *testing.T) {
	p := func(extra string) string {
		return `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"groupPrefix":"krateo:ia:","namespaces":["t-.*"]` + extra + `}]}`
	}
	cfg, err := ParsePolicies([]byte(p("")))
	require.NoError(t, err)
	assert.Equal(t, DefaultPolicyTTL, cfg.Policies[0].MaxTTL())
	assert.Equal(t, []string{"krateo:ia:"}, cfg.Prefixes())
	assert.True(t, cfg.Policies[0].AllowsNamespace("t-a"))
	assert.False(t, cfg.Policies[0].AllowsNamespace("xt-a"))
	assert.False(t, cfg.Policies[0].AllowsNamespace("t-a-"+"\n"))
	assert.True(t, cfg.Policies[0].AllowsCaller("a", nil))
	assert.False(t, cfg.Policies[0].AllowsCaller("b", []string{"g"}))

	empty, err := ParsePolicies([]byte(`{"policies":[]}`))
	require.NoError(t, err)
	assert.Empty(t, empty.Prefixes())
	none, err := LoadPolicies("")
	require.NoError(t, err)
	assert.Empty(t, none.Policies)

	bad := map[string]string{
		"unknown field":         `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"groupPrefix":"p:","namespaces":["x"],"namespace":"x"}]}`,
		"no callers":            `{"policies":[{"name":"ia","callers":{},"groupPrefix":"p:","namespaces":["x"]}]}`,
		"no namespaces":         `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"groupPrefix":"p:","namespaces":[]}]}`,
		"no prefix":             `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"groupPrefix":"","namespaces":["x"]}]}`,
		"bad regex":             `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"groupPrefix":"p:","namespaces":["("]}]}`,
		"bad name":              `{"policies":[{"name":"I_A","callers":{"usernames":["a"]},"groupPrefix":"p:","namespaces":["x"]}]}`,
		"bad ttl":               p(`,"ttl":"0s"`),
		"prefix is krateo:loa:": `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"groupPrefix":"krateo:loa:","namespaces":["x"]}]}`,
		"prefix is krateo:":     `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"groupPrefix":"krateo:","namespaces":["x"]}]}`,
		"prefix is system:":     `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"groupPrefix":"system:x:","namespaces":["x"]}]}`,
		"duplicate name":        `{"policies":[` + `{"name":"ia","callers":{"usernames":["a"]},"groupPrefix":"p:","namespaces":["x"]},{"name":"ia","callers":{"usernames":["a"]},"groupPrefix":"q:","namespaces":["x"]}]}`,
		"overlapping prefixes":  `{"policies":[` + `{"name":"a","callers":{"usernames":["a"]},"groupPrefix":"p:","namespaces":["x"]},{"name":"b","callers":{"usernames":["a"]},"groupPrefix":"p:q:","namespaces":["x"]}]}`,
	}
	for name, doc := range bad {
		_, err := ParsePolicies([]byte(doc))
		assert.Error(t, err, name)
	}
}

// clusterNamespaces: present, absent, terminating, and a failing apiserver.
func TestClusterNamespaces(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/namespaces/live":
			_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Namespace", "apiVersion": "v1", "metadata": map[string]any{"name": "live"}, "status": map[string]any{"phase": "Active"}})
		case "/api/v1/namespaces/dying":
			_ = json.NewEncoder(w).Encode(map[string]any{"kind": "Namespace", "apiVersion": "v1", "metadata": map[string]any{"name": "dying", "deletionTimestamp": time.Now().UTC().Format(time.RFC3339)}, "status": map[string]any{"phase": "Terminating"}})
		case "/api/v1/namespaces/broken":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","code":500}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`))
		}
	}))
	defer srv.Close()
	c := clusterNamespaces{&rest.Config{Host: srv.URL}}
	for name, want := range map[string]bool{"live": true, "dying": false, "gone": false} {
		got, err := c.Active(t.Context(), name)
		require.NoError(t, err, name)
		assert.Equal(t, want, got, name)
	}
	_, err := c.Active(t.Context(), "broken")
	assert.Error(t, err)
}
