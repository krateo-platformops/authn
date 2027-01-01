package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/krateo-platformops/authn/internal/credentialreaders"
	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Without readers the chart renders what it did before there were any: nothing
// of it, and the same for every way to say so.
func TestChartCredentialReadersAreOffByDefault(t *testing.T) {
	base, err := renderChart(t)
	require.NoError(t, err, base)
	for _, s := range []string{"credential-reader", credentialreaders.EnvRoles} {
		assert.NotContains(t, base, s)
	}
	for _, v := range []string{"[]", "null"} {
		out, err := renderChartWith(t, []string{"--set-json", "credentialReaders=" + v})
		require.NoError(t, err, out)
		assert.Equal(t, base, out, v)
	}
}

const twoReaders = `credentialReaders=[{"name":"reader","namespace":"apps","serviceIdentities":["svc-one","2"]},{"name":"other","namespace":"more"}]`

func subjectsOf(accounts ...string) []any {
	var out []any
	for _, a := range accounts {
		ns, name, _ := strings.Cut(a, "/")
		out = append(out, map[string]any{"kind": "ServiceAccount", "name": name, "namespace": ns})
	}
	return out
}

// With readers: 16 Roles without a rules key, each bound to all of them, and
// the names authn gets. authn may get and update exactly these Roles. The
// service identities are in a Role of the reader that lists them, for it alone.
// Nothing else changes.
func TestChartCredentialReadersGrantsExactlyThat(t *testing.T) {
	base, err := renderChart(t)
	require.NoError(t, err, base)
	before := map[string]map[string]any{}
	for _, d := range docs(t, base) {
		kind, name, ns := meta(d)
		before[kind+" "+ns+"/"+name] = d
	}
	out, err := renderChartWith(t, []string{"--set-json", twoReaders})
	require.NoError(t, err, out)

	var roles, want []string
	for i := range 16 {
		want = append(want, fmt.Sprintf("authn-credential-readers-%d", i))
	}
	static := map[string]map[string]any{}
	bound, told, allowed := 0, 0, 0
	for _, d := range docs(t, out) {
		kind, name, ns := meta(d)
		was, known := before[kind+" "+ns+"/"+name]
		switch {
		case slices.Contains(want, name) && kind == "Role":
			roles = append(roles, name)
			assert.NotContains(t, d, "rules", "authn writes them, and the chart must not")
			assert.Empty(t, ns, "in the release's namespace")
		case slices.Contains(want, name) && kind == "RoleBinding":
			bound++
			assert.Equal(t, map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name}, d["roleRef"])
			assert.Equal(t, subjectsOf("apps/reader", "more/other"), d["subjects"])
		case strings.HasPrefix(name, "authn-credential-reader-"):
			static[kind] = d
		case kind == "ConfigMap" && known:
			data := d["data"].(map[string]any)
			raw, _ := data[credentialreaders.EnvRoles].(string)
			if raw == "" {
				assert.Equal(t, was, d, name)
				continue
			}
			got, err := credentialreaders.LoadRoles(raw)
			require.NoError(t, err)
			assert.Equal(t, want, got, "authn knows the same Roles")
			told++
			delete(data, credentialreaders.EnvRoles)
			assert.Equal(t, was, d)
		case kind == "Role" && known && len(d["rules"].([]any)) != len(was["rules"].([]any)):
			rules := d["rules"].([]any)
			names := make([]any, len(want))
			for i, n := range want {
				names[i] = n
			}
			assert.Equal(t, append(slices.Clone(was["rules"].([]any)), map[string]any{
				"apiGroups": []any{"rbac.authorization.k8s.io"}, "resources": []any{"roles"}, "resourceNames": names, "verbs": []any{"get", "update"},
			}), rules, "authn's own rights")
			allowed++
		case kind == "Deployment":
		default:
			assert.Equal(t, was, d, "%s %s", kind, name)
		}
	}
	assert.Equal(t, want, roles)
	assert.Equal(t, 16, bound)
	assert.Equal(t, 1, told, "authn is told of the Roles")
	assert.Equal(t, 1, allowed, "authn may get and update them")

	require.Len(t, static, 2, "one Role and its binding, for the reader that lists identities")
	assert.Equal(t, []any{map[string]any{"apiGroups": []any{""}, "resources": []any{"secrets"}, "verbs": []any{"get"},
		"resourceNames": []any{"svc-one-clientconfig", "2-clientconfig"}}}, static["Role"]["rules"])
	_, roleName, _ := meta(static["Role"])
	assert.Equal(t, map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": roleName}, static["RoleBinding"]["roleRef"])
	assert.Equal(t, subjectsOf("apps/reader"), static["RoleBinding"]["subjects"])
}

// The names the chart renders for a service identity are the ones authn stores
// its credential under, with both namings: the schema lets no other username in.
func TestChartServiceIdentitiesAreNamedAsAuthnNamesThem(t *testing.T) {
	long := strings.Repeat("a", 63)
	for _, u := range []string{"svc", "a", "0", "svc-one", "a--b", "x-clientconfig", long} {
		out, err := renderChartWith(t, []string{"--set-json", fmt.Sprintf(`credentialReaders=[{"name":"r","namespace":"n","serviceIdentities":[%q]}]`, u)})
		require.NoError(t, err, out)
		secret := storage.Naming{}.SessionName(u)
		assert.Equal(t, secret, storage.Naming{Exact: true}.SessionName(u))
		assert.True(t, storage.IsSessionSecretName(secret))
		assert.Contains(t, out, fmt.Sprintf("  - %q\n", secret))
	}
	for _, u := range []string{"", "a.b", "A", "a_b", "-a", "a-", "a/b", "system:x", long + "a", "svc-stepup", "svc-clientconfig-stepup", "authn"} {
		out, err := renderChartWith(t, []string{"--set-json", fmt.Sprintf(`credentialReaders=[{"name":"r","namespace":"n","serviceIdentities":[%q]}]`, u)})
		require.Error(t, err, u)
		assert.Contains(t, out, "serviceIdentities", u)
	}
}

func TestChartCredentialReadersRefusals(t *testing.T) {
	one := func(s string) string { return `credentialReaders=[` + s + `]` }
	const ok = `{"name":"r","namespace":"n"}`
	for name, tc := range map[string]struct {
		sets []string
		says string
	}{
		"no name":             {[]string{one(`{"namespace":"n"}`)}, "name"},
		"no namespace":        {[]string{one(`{"name":"r"}`)}, "namespace"},
		"an extra key":        {[]string{one(`{"name":"r","namespace":"n","kind":"User"}`)}, "kind"},
		"not a name":          {[]string{one(`{"name":"system:serviceaccount:n:r","namespace":"n"}`)}, "name"},
		"not a namespace":     {[]string{one(`{"name":"r","namespace":"a.b"}`)}, "namespace"},
		"the same item twice": {[]string{one(ok + "," + ok)}, "credentialReaders"},
		"the same account twice": {[]string{one(ok + `,{"name":"r","namespace":"n","serviceIdentities":["svc"]}`)},
			"r in the namespace n is there twice"},
		"an identity twice":         {[]string{one(`{"name":"r","namespace":"n","serviceIdentities":["svc","svc"]}`)}, "serviceIdentities"},
		"authn's own account":       {[]string{one(`{"name":"authn","namespace":"default"}`)}, "authn's own account"},
		"authn's account, renamed":  {[]string{`serviceAccount={"name":"idp"}`, one(`{"name":"idp","namespace":"default"}`)}, "authn's own account"},
		"authn's username, renamed": {[]string{`env={"AUTHN_USERNAME":"idp"}`, one(`{"name":"r","namespace":"n","serviceIdentities":["idp"]}`)}, "authn's own identity"},
		"authn's username, shortened": {[]string{`env={"AUTHN_USERNAME":"Id.P"}`, one(`{"name":"r","namespace":"n","serviceIdentities":["idp"]}`)},
			"authn's own identity"},
		"the variable by hand": {[]string{`env={"` + credentialreaders.EnvRoles + `":"[\"a\"]"}`}, "set credentialReaders instead"},
	} {
		t.Run(name, func(t *testing.T) {
			var flags []string
			for _, s := range tc.sets {
				flags = append(flags, "--set-json", s)
			}
			out, err := renderChartWith(t, flags)
			require.Error(t, err, out)
			assert.Contains(t, out, tc.says)
		})
	}

	// An account of that name elsewhere is another one.
	out, err := renderChartWith(t, []string{"--set-json", one(`{"name":"authn","namespace":"n"}`)})
	require.NoError(t, err, out)
}

// The Roles' names stay names with the longest release name there is.
func TestChartCredentialReadersWithALongName(t *testing.T) {
	out, err := renderChartWith(t, []string{"--set-json", twoReaders}, "fullnameOverride="+strings.Repeat("a", 63))
	require.NoError(t, err, out)
	for _, d := range docs(t, out) {
		if kind, name, _ := meta(d); strings.Contains(name, "-credential-reader") {
			assert.LessOrEqual(t, len(name), 253, kind)
		}
		if data, _ := d["data"].(map[string]any); data[credentialreaders.EnvRoles] != nil {
			roles, err := credentialreaders.LoadRoles(data[credentialreaders.EnvRoles].(string))
			require.NoError(t, err)
			assert.Len(t, roles, 16)
		}
	}
}

// The default is in values.yaml and in the schema, and both are empty.
func TestChartCredentialReadersDefault(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "helm", "authn", "values.schema.json"))
	require.NoError(t, err)
	var schema struct {
		Properties map[string]struct {
			Default any `json:"default"`
		} `json:"properties"`
	}
	require.NoError(t, json.Unmarshal(b, &schema))
	assert.Equal(t, []any{}, schema.Properties["credentialReaders"].Default)
	b, err = os.ReadFile(filepath.Join("..", "..", "helm", "authn", "values.yaml"))
	require.NoError(t, err)
	assert.Contains(t, string(b), "\ncredentialReaders: []\n")
}
