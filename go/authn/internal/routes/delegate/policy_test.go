package delegate

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

// okf-feature: namespace-delegation
func TestParsePolicies(t *testing.T) {
	p := func(extra string) string {
		return `{"reservedPrefixes":["krateo:ia:"],"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:ia:","namespaces":["t-.*"]` + extra + `}]}`
	}
	cfg, err := ParsePolicies([]byte(p("")))
	require.NoError(t, err)
	assert.Equal(t, DefaultPolicyTTL, cfg.Policies[0].MaxTTL())
	assert.Equal(t, []string{"krateo:ia:"}, cfg.Prefixes())
	assert.True(t, cfg.Policies[0].AllowsNamespace("t-a"))
	assert.False(t, cfg.Policies[0].AllowsNamespace("xt-a"))
	assert.False(t, cfg.Policies[0].AllowsNamespace("t-a-"+"\n"))
	assert.True(t, cfg.Policies[0].AllowsCaller("a"))
	assert.False(t, cfg.Policies[0].AllowsCaller("b"))

	empty, err := ParsePolicies([]byte(`{"policies":[]}`))
	require.NoError(t, err)
	assert.Empty(t, empty.Prefixes())
	none, err := LoadPolicies("")
	require.NoError(t, err)
	assert.Empty(t, none.Policies)

	bad := map[string]string{
		"unknown field":         `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:p:","namespaces":["x"],"namespace":"x"}]}`,
		"no callers":            `{"policies":[{"name":"ia","callers":{},"audience":"ia-aud","groupPrefix":"krateo:p:","namespaces":["x"]}]}`,
		"no namespaces":         `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:p:","namespaces":[]}]}`,
		"no prefix":             `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"","namespaces":["x"]}]}`,
		"bad regex":             `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:p:","namespaces":["("]}]}`,
		"bad name":              `{"policies":[{"name":"I_A","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:p:","namespaces":["x"]}]}`,
		"bad ttl":               p(`,"ttl":"0s"`),
		"prefix is krateo:loa:": `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:loa:","namespaces":["x"]}]}`,
		"prefix is krateo:principal:": `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:principal:","namespaces":["x"]}]}`,
		"prefix is krateo:":     `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:","namespaces":["x"]}]}`,
		"prefix is system:":     `{"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"system:x:","namespaces":["x"]}]}`,
		"duplicate name":        `{"policies":[` + `{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:p:","namespaces":["x"]},{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:q:","namespaces":["x"]}]}`,
		"overlapping prefixes":  `{"policies":[` + `{"name":"a","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:p:","namespaces":["x"]},{"name":"b","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:p:","namespaces":["x"]}]}`,
	}
	for name, doc := range bad {
		_, err := ParsePolicies([]byte(doc))
		assert.Error(t, err, name)
	}
}

const onePolicyDoc = `"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"krateo:ia:","namespaces":[%s]}]`

// F1: a namespace pattern that doesn't compile ALONE is refused. Wrapped in
// ^(?:...)$ first, "tenant-a)|(.*" compiles and matches every namespace.
func TestNamespacePatternMustCompileAlone(t *testing.T) {
	const evil = "tenant-a)|(.*"
	wrapped := regexp.MustCompile(`^(?:` + evil + `)$`)
	require.True(t, wrapped.MatchString("kube-system"), "the old wrapper let this pattern match kube-system")
	_, err := regexp.Compile(evil)
	require.Error(t, err)

	_, err = ParsePolicies([]byte(`{"reservedPrefixes":["krateo:ia:"],` + fmt.Sprintf(onePolicyDoc, `"`+evil+`"`) + `}`))
	require.Error(t, err, "the policy is refused at start-up")
	assert.Contains(t, err.Error(), "namespaces pattern")

	// Control: the sane pattern is accepted and anchored.
	cfg, err := ParsePolicies([]byte(`{"reservedPrefixes":["krateo:ia:"],` + fmt.Sprintf(onePolicyDoc, `"tenant-a"`) + `}`))
	require.NoError(t, err)
	assert.True(t, cfg.Policies[0].AllowsNamespace("tenant-a"))
	assert.False(t, cfg.Policies[0].AllowsNamespace("kube-system"))
}

// F2: every policy's prefix must be in the sticky reservedPrefixes, which
// stays reserved with no policy at all.
func TestReservedPrefixesAreSticky(t *testing.T) {
	_, err := ParsePolicies([]byte(`{` + fmt.Sprintf(onePolicyDoc, `"t"`) + `}`))
	require.Error(t, err, "a policy whose prefix isn't reserved is refused")
	assert.Contains(t, err.Error(), "reservedPrefixes")
	_, err = ParsePolicies([]byte(`{"reservedPrefixes":["krateo:other:"],` + fmt.Sprintf(onePolicyDoc, `"t"`) + `}`))
	require.Error(t, err)

	// The policy removed, the prefix stays reserved.
	cfg, err := ParsePolicies([]byte(`{"reservedPrefixes":["krateo:ia:"],"policies":[]}`))
	require.NoError(t, err)
	assert.Equal(t, []string{"krateo:ia:"}, cfg.Prefixes())

	for name, doc := range map[string]string{
		"overlap":    `{"reservedPrefixes":["krateo:a:","krateo:a:"]}`,
		"empty":      `{"reservedPrefixes":[""]}`,
		"system:":    `{"reservedPrefixes":["system:x:"]}`,
		"krateo:loa": `{"reservedPrefixes":["krateo:loa:"]}`,
	} {
		_, err := ParsePolicies([]byte(doc))
		assert.Error(t, err, name)
	}
}

// F3: the audience is required and must be a token audience.
//
// okf-feature: namespace-delegation
func TestPolicyAudienceIsRequired(t *testing.T) {
	for name, aud := range map[string]string{"missing": "", "not a token audience": "has space"} {
		doc := `{"reservedPrefixes":["krateo:ia:"],` + fmt.Sprintf(onePolicyDoc, `"t"`) + `}`
		doc = strings.Replace(doc, `"audience":"ia-aud"`, `"audience":"`+aud+`"`, 1)
		_, err := ParsePolicies([]byte(doc))
		assert.Error(t, err, name)
	}
}

// F4: callers match on usernames only; callers.groups is gone.
func TestCallersGroupsIsRefused(t *testing.T) {
	doc := `{"reservedPrefixes":["krateo:ia:"],"policies":[{"name":"ia","callers":{"usernames":["a"],"groups":["g"]},"audience":"ia-aud","groupPrefix":"krateo:ia:","namespaces":["t"]}]}`
	_, err := ParsePolicies([]byte(doc))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "groups")
	doc = `{"reservedPrefixes":["krateo:ia:"],"policies":[{"name":"ia","callers":{"groups":["g"]},"audience":"ia-aud","groupPrefix":"krateo:ia:","namespaces":["t"]}]}`
	_, err = ParsePolicies([]byte(doc))
	assert.Error(t, err, "groups alone is no caller either")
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

// A groupPrefix must be krateo:<name>: so it can never build the name of a
// group that exists ("cluster-" + "admins" = "cluster-admins"). Each refusal
// names the rule; the control is accepted.
//
// okf-feature: namespace-delegation
func TestGroupPrefixMustBeKrateoName(t *testing.T) {
	doc := func(prefix string) string {
		return `{"reservedPrefixes":["` + prefix + `"],"policies":[{"name":"ia","callers":{"usernames":["a"]},"audience":"ia-aud","groupPrefix":"` + prefix + `","namespaces":["x"]}]}`
	}
	_, err := ParsePolicies([]byte(doc("krateo:ia:")))
	require.NoError(t, err, "control")
	_, err = ParsePolicies([]byte(doc("krateo:incident-analysis2:")))
	require.NoError(t, err, "control: digits and dashes in the name")

	for name, prefix := range map[string]string{
		"builds an existing group": "cluster-",
		"no krateo: start":         "acme:ia:",
		"no trailing colon":        "krateo:ia",
		"two segments":             "krateo:a:b:",
		"empty name":               "krateo::",
		"uppercase":                "krateo:IA:",
		"dash edge":                "krateo:-ia:",
		"krateo:x without colon is a username prefix": "krateo:delegated",
		"leading space": " krateo:ia:",
	} {
		_, err := ParsePolicies([]byte(doc(prefix)))
		require.Error(t, err, name)
		assert.Contains(t, err.Error(), "krateo:<name>:", name)
	}
}
