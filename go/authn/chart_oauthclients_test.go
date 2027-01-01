package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/krateo-platformops/authn/internal/routes/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var oneClient = []string{
	"publicURL=https://authn.example.com",
	"oauthClients.clients[0].clientId=ci",
	"oauthClients.clients[0].username=ci",
	"oauthClients.clients[0].groups[0]=ci",
	"oauthClients.clients[0].secretRef.name=ci-oauth",
	"oauthClients.clients[0].certificateRef.name=ci-cert",
	"oauthClients.clients[1].clientId=other",
	"oauthClients.clients[1].username=other",
	"oauthClients.clients[1].secretRef.name=other-oauth",
	"oauthClients.clients[1].secretRef.namespace=team",
}

// Off by default: no ConfigMap, no Role, no mount, no key.
//
// okf-feature: oauth-clients
func TestChartOAuthClientsAreOffByDefault(t *testing.T) {
	out, err := renderChart(t)
	require.NoError(t, err, out)
	assert.NotContains(t, out, "oauth-clients")
	assert.NotContains(t, out, "AUTHN_OAUTH_CLIENTS_FILE")
	assert.NotContains(t, out, "AUTHN_PUBLIC_URL")
}

// Declared clients render a ConfigMap authn's own parser accepts, and one Role
// per namespace that reads the referenced Secrets by name and nothing else.
//
// okf-feature: oauth-clients
func TestChartOAuthClientsRenderTheirRBAC(t *testing.T) {
	out, err := renderChart(t, oneClient...)
	require.NoError(t, err, out)
	assert.Contains(t, out, "AUTHN_OAUTH_CLIENTS_FILE: /etc/authn/oauth-clients/clients.json")
	assert.Contains(t, out, `AUTHN_PUBLIC_URL: "https://authn.example.com"`)
	assert.Contains(t, out, "mountPath: /etc/authn/oauth-clients")
	assert.Contains(t, out, "checksum/oauth-clients")

	var roles, bindings int
	for _, d := range docs(t, out) {
		kind, name, ns := meta(d)
		switch {
		case kind == "ConfigMap" && strings.HasSuffix(name, "-oauth-clients"):
			data := d["data"].(map[string]any)["clients.json"].(string)
			// authn's own parser accepts what the chart renders.
			cfg, err := token.ParseConfig([]byte(data))
			require.NoError(t, err, data)
			require.Len(t, cfg.Clients, 2)
			assert.Equal(t, "ci-oauth", cfg.Clients[0].SecretRef.Name)
			assert.Equal(t, "default", cfg.Clients[0].SecretRef.Namespace, "the release's namespace by default")
			assert.Equal(t, "secretHash", cfg.Clients[0].SecretRef.Key)
			assert.Equal(t, "team", cfg.Clients[1].SecretRef.Namespace)
			// Nothing but references: no credential.
			var raw map[string]any
			require.NoError(t, json.Unmarshal([]byte(data), &raw))
			assert.NotContains(t, data, "password")
		case kind == "Role" && strings.HasSuffix(name, "-oauth-clients"):
			roles++
			rules := d["rules"].([]any)
			require.Len(t, rules, 1)
			rule := rules[0].(map[string]any)
			assert.Equal(t, []any{"secrets"}, rule["resources"])
			assert.Equal(t, []any{"get"}, rule["verbs"], "get, no list or watch")
			switch ns {
			case "default":
				assert.Equal(t, []any{"ci-cert", "ci-oauth"}, rule["resourceNames"])
			case "team":
				assert.Equal(t, []any{"other-oauth"}, rule["resourceNames"])
			default:
				t.Errorf("a Role in %q", ns)
			}
		case kind == "RoleBinding" && strings.HasSuffix(name, "-oauth-clients"):
			bindings++
		case kind == "ClusterRole" || kind == "ClusterRoleBinding":
			assert.NotContains(t, name, "oauth", "nothing cluster-scoped is added")
		}
	}
	assert.Equal(t, 2, roles)
	assert.Equal(t, 2, bindings)
}

// Clients without a public URL, a client with no credential, and the env keys
// the values render refuse to render.
func TestChartOAuthClientsRefuseWhatCantWork(t *testing.T) {
	_, err := renderChart(t, oneClient[1:]...)
	assert.Error(t, err, "no publicURL")
	_, err = renderChart(t, "env.AUTHN_PUBLIC_URL=https://x.example.com")
	assert.Error(t, err)
	_, err = renderChart(t, "publicURL=https://authn.example.com", "oauthClients.clients[0].clientId=ci", "oauthClients.clients[0].username=ci")
	assert.Error(t, err, "a client with no secretRef or certificateRef fails the schema")
}
