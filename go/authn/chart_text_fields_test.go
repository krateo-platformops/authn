package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Text fields of the chart are checked and quoted. Every string of the values
// that a template writes comes back from the parsed output as the same text,
// also when it looks like a number, a boolean, a comment or a mapping. A value
// that is a name has a pattern in values.schema.json too. A string that is new
// in the schema fails here until it is listed in textFields.

// textField is one string of the values. values is the JSON of the values that
// set it, with $T where the text goes.
type textField struct {
	values string
	// name: the schema refuses "not a name".
	name bool
	// unwritten: no template writes the text.
	unwritten bool
	// refusal: a template may refuse the text itself, naming this.
	refusal string
}

const (
	textFieldsIngress  = `"ingress":{"enabled":true,`
	textFieldsClient   = `"publicURL":"https://a.example.com","oauthClients":{"clients":[{"clientId":"c","username":"u",`
	textFieldsPolicy   = `"delegation":{"reservedPrefixes":["krateo:x:"],"policies":[{`
	textFieldsAudience = `"audienceExchange":{"audiences":[{`
	textFieldsWriter   = `"groups":{"writers":{"mode":"refuse","allowed":[{`
	textFieldsPrevious = `"jwt":{"previousKeys":[{`
	// Everything that carries the chart's names.
	textFieldsAll = `"publicURL":"https://a.example.com","ingress":{"enabled":true,"tls":[{"secretName":"s","hosts":["h"]}]},` +
		`"internal":{"tls":{"issuerRef":{"kind":"Issuer","name":"ca"}}},"tls":{"issuerRef":{"kind":"Issuer","name":"ca"}},` +
		`"edge":{"clientAddress":{"enabled":true},"networkPolicy":{"from":[{"podSelector":{}}]}},` +
		`"oauthClients":{"clients":[{"clientId":"c","username":"u","secretRef":{"name":"s"}}]},` +
		`"audienceExchange":{"audiences":[{"audience":"a"}]},"delegation":{"reservedPrefixes":["krateo:x:"]},` +
		`"autoscaling":{"enabled":true},"loginTimes":{"namespace":"l"},"people":{"namespace":"p","blockedPolicy":{"mode":"refuse"}},"pam":{"credentialsNamespace":"c"},` +
		`"groups":{"writers":{"mode":"refuse","allowed":[{"name":"w","users":["u"],"names":["*"]}]}},` +
		`"credentialReaders":[{"name":"r","namespace":"n","serviceIdentities":["s"]}]`
)

var textFields = map[string]textField{
	"global.imageRegistry":    {values: `{"global":{"imageRegistry":$T}}`, name: true},
	"image.registry":          {values: `{"image":{"registry":$T}}`, name: true},
	"image.repository":        {values: `{"image":{"repository":$T}}`, name: true},
	"image.tag":               {values: `{"image":{"tag":$T}}`, name: true},
	"image.pullPolicy":        {values: `{"image":{"pullPolicy":$T}}`},
	"imagePullSecrets[].name": {values: `{"imagePullSecrets":[{"name":$T}]}`, name: true},
	"nameOverride":            {values: `{` + textFieldsAll + `,"nameOverride":$T}`, name: true},
	"fullnameOverride":        {values: `{` + textFieldsAll + `,"fullnameOverride":$T}`, name: true},
	"serviceAccount.name":     {values: `{` + textFieldsAll + `,"serviceAccount":{"name":$T}}`, name: true},

	"serviceAccount.annotations.*": {values: `{"serviceAccount":{"annotations":{"k":$T}}}`},
	"podAnnotations.*":             {values: `{"podAnnotations":{"k":$T}}`},
	"podLabels.*":                  {values: `{"podLabels":{"k":$T}}`},
	"service.annotations.*":        {values: `{"service":{"annotations":{"k":$T}}}`},
	"nodeSelector.*":               {values: `{"nodeSelector":{"k":$T}}`},
	"service.type":                 {values: `{"service":{"type":$T}}`},

	"internal.tls.issuerRef.kind": {values: `{"internal":{"tls":{"issuerRef":{"name":"ca","kind":$T}}}}`, refusal: "internal.tls.issuerRef.kind"},
	"internal.tls.issuerRef.name": {values: `{"internal":{"tls":{"issuerRef":{"kind":"Issuer","name":$T}}}}`, name: true},
	"tls.issuerRef.kind":          {values: `{"tls":{"issuerRef":{"name":"ca","kind":$T}}}`, refusal: "tls.issuerRef.kind"},
	"tls.issuerRef.name":          {values: `{"tls":{"issuerRef":{"kind":"Issuer","name":$T}}}`, name: true},
	"edge.clientAddress.header": {values: `{"edge":{"clientAddress":{"enabled":true,"header":$T},"networkPolicy":{"from":[{"podSelector":{}}]}}}`,
		name: true, refusal: "edge.clientAddress.header"},

	"groups.reserved[]":                        {values: `{"groups":{"reserved":[$T]}}`},
	"groups.writers.mode":                      {values: `{"groups":{"writers":{"mode":$T,"allowed":[{"name":"w","users":["u"],"names":["*"]}]}}}`, unwritten: true},
	"groups.writers.protected[]":               {values: `{` + textFieldsWriter + `"name":"w","users":["u"],"names":["*"]}],"protected":[$T]}}}`},
	"groups.writers.allowed[].name":            {values: `{` + textFieldsWriter + `"name":$T,"users":["u"],"names":["*"]}]}}}`, unwritten: true},
	"groups.writers.allowed[].users[]":         {values: `{` + textFieldsWriter + `"name":"w","users":[$T],"names":["*"]}]}}}`},
	"groups.writers.allowed[].userPrefixes[]":  {values: `{` + textFieldsWriter + `"name":"w","userPrefixes":[$T],"names":["*"]}]}}}`},
	"groups.writers.allowed[].userGroups[]":    {values: `{` + textFieldsWriter + `"name":"w","userGroups":[$T],"names":["*"]}]}}}`},
	"groups.writers.allowed[].names[]":         {values: `{` + textFieldsWriter + `"name":"w","users":["u"],"names":[$T]}]}}}`},
	"groups.writers.allowed[].groups[]":        {values: `{` + textFieldsWriter + `"name":"w","users":["u"],"names":["*"],"groups":[$T]}]}}}`},
	"groups.writers.allowed[].groupPrefixes[]": {values: `{` + textFieldsWriter + `"name":"w","users":["u"],"names":["*"],"groupPrefixes":[$T]}]}}}`},
	"groups.writers.allowed[].mappingRights[]": {values: `{` + textFieldsWriter + `"name":"w","users":["u"],"names":["*"],"mappingRights":[$T]}]}}}`},

	"usernames.refusedPrefixes[]":   {values: `{"usernames":{"refusedPrefixes":[$T]}}`},
	"usernames.refusedParts[]":      {values: `{"usernames":{"refusedParts":[$T]}}`},
	"usernames.move.stepUpMaxAge":   {values: `{"usernames":{"move":{"enabled":true,"stepUpMaxAge":$T}}}`},
	"secondFactor.requiredGroups[]": {values: `{"secondFactor":{"requiredGroups":[$T]}}`},
	"oneInstallation.mode":          {values: `{"oneInstallation":{"mode":$T}}`},
	"oneInstallation.takeOverFrom":  {values: `{"oneInstallation":{"takeOverFrom":$T}}`, name: true},
	"loginTimes.namespace":          {values: `{"loginTimes":{"namespace":$T}}`, name: true},
	"people.namespace":              {values: `{"people":{"namespace":$T}}`, name: true},
	"people.blockedPolicy.mode":     {values: `{"people":{"namespace":"p","blockedPolicy":{"mode":$T}}}`},
	// Without serviceIdentities: the Role for those is named after a hash of both.
	"credentialReaders[].name":                {values: `{"credentialReaders":[{"name":$T,"namespace":"n"}]}`, name: true},
	"credentialReaders[].namespace":           {values: `{"credentialReaders":[{"name":"r","namespace":$T}]}`, name: true},
	"credentialReaders[].serviceIdentities[]": {values: `{"credentialReaders":[{"name":"r","namespace":"n","serviceIdentities":[$T]}]}`, name: true},
	"publicURL":             {values: `{"publicURL":$T}`},
	"cors.allowedOrigins[]": {values: `{"cors":{"allowedOrigins":[$T]}}`, name: true, refusal: "cors.allowedOrigins"},

	"oauthClients.clients[].clientId":    {values: `{"publicURL":"https://a.example.com","oauthClients":{"clients":[{"clientId":$T,"username":"u","secretRef":{"name":"s"}}]}}`, name: true},
	"oauthClients.clients[].username":    {values: `{"publicURL":"https://a.example.com","oauthClients":{"clients":[{"clientId":"c","username":$T,"secretRef":{"name":"s"}}]}}`, name: true},
	"oauthClients.clients[].groups[]":    {values: `{` + textFieldsClient + `"secretRef":{"name":"s"},"groups":[$T]}]}}`},
	"oauthClients.clients[].displayName": {values: `{` + textFieldsClient + `"secretRef":{"name":"s"},"displayName":$T}]}}`},
	"oauthClients.clients[].principal":   {values: `{` + textFieldsClient + `"secretRef":{"name":"s"},"principal":$T}]}}`},
	"oauthClients.clients[].maxTokenTTL": {values: `{` + textFieldsClient + `"secretRef":{"name":"s"},"maxTokenTTL":$T}]}}`},

	"oauthClients.clients[].secretRef.name":           {values: `{` + textFieldsClient + `"secretRef":{"name":$T}}]}}`, name: true},
	"oauthClients.clients[].secretRef.key":            {values: `{` + textFieldsClient + `"secretRef":{"name":"s","key":$T}}]}}`, name: true},
	"oauthClients.clients[].secretRef.namespace":      {values: `{` + textFieldsClient + `"secretRef":{"name":"s","namespace":$T}}]}}`, name: true},
	"oauthClients.clients[].certificateRef.name":      {values: `{` + textFieldsClient + `"certificateRef":{"name":$T}}]}}`, name: true},
	"oauthClients.clients[].certificateRef.namespace": {values: `{` + textFieldsClient + `"certificateRef":{"name":"s","namespace":$T}}]}}`, name: true},

	"pam.credentialsNamespace": {values: `{"pam":{"credentialsNamespace":$T}}`, name: true},
	"pam.certSubjectPrefix":    {values: `{"pam":{"credentialsNamespace":"c","certSubjectPrefix":$T}}`},
	"pam.certGroupPrefix":      {values: `{"pam":{"credentialsNamespace":"c","certGroupPrefix":$T}}`},
	"pam.stepUpMaxAge":         {values: `{"pam":{"credentialsNamespace":"c","stepUpMaxAge":$T}}`},
	"pam.tokenTTL":             {values: `{"pam":{"credentialsNamespace":"c","tokenTTL":$T}}`},

	"delegation.reuseMinRemaining":              {values: `{"delegation":{"reuseMinRemaining":$T}}`},
	"delegation.reservedPrefixes[]":             {values: `{"delegation":{"reservedPrefixes":[$T]}}`},
	"delegation.policies[].name":                {values: `{` + textFieldsPolicy + `"name":$T,"callers":{"usernames":["u"]},"audience":"a","groupPrefix":"krateo:x:","namespaces":["n"]}]}}`, name: true},
	"delegation.policies[].callers.usernames[]": {values: `{` + textFieldsPolicy + `"name":"p","callers":{"usernames":[$T]},"audience":"a","groupPrefix":"krateo:x:","namespaces":["n"]}]}}`},
	"delegation.policies[].audience":            {values: `{` + textFieldsPolicy + `"name":"p","callers":{"usernames":["u"]},"audience":$T,"groupPrefix":"krateo:x:","namespaces":["n"]}]}}`},
	"delegation.policies[].groupPrefix":         {values: `{` + textFieldsPolicy + `"name":"p","callers":{"usernames":["u"]},"audience":"a","groupPrefix":$T,"namespaces":["n"]}]}}`},
	"delegation.policies[].namespaces[]":        {values: `{` + textFieldsPolicy + `"name":"p","callers":{"usernames":["u"]},"audience":"a","groupPrefix":"krateo:x:","namespaces":[$T]}]}}`},
	"delegation.policies[].ttl":                 {values: `{` + textFieldsPolicy + `"name":"p","callers":{"usernames":["u"]},"audience":"a","groupPrefix":"krateo:x:","namespaces":["n"],"ttl":$T}]}}`},

	"audienceExchange.audiences[].audience":     {values: `{` + textFieldsAudience + `"audience":$T}]}}`},
	"audienceExchange.audiences[].ttl":          {values: `{` + textFieldsAudience + `"audience":"a","ttl":$T}]}}`},
	"audienceExchange.audiences[].stepUpMaxAge": {values: `{` + textFieldsAudience + `"audience":"a","stepUpMaxAge":$T}]}}`},

	"ingress.className":                {values: `{` + textFieldsIngress + `"className":$T}}`, name: true},
	"ingress.annotations.*":            {values: `{` + textFieldsIngress + `"annotations":{"k":$T}}}`},
	"ingress.hosts[].host":             {values: `{` + textFieldsIngress + `"hosts":[{"host":$T,"paths":[{"path":"/"}]}]}}`, name: true},
	"ingress.hosts[].paths[].path":     {values: `{` + textFieldsIngress + `"hosts":[{"host":"h","paths":[{"path":$T}]}]}}`},
	"ingress.hosts[].paths[].pathType": {values: `{` + textFieldsIngress + `"hosts":[{"host":"h","paths":[{"path":"/","pathType":$T}]}]}}`},
	"ingress.tls[].secretName":         {values: `{` + textFieldsIngress + `"tls":[{"secretName":$T,"hosts":["h"]}]}}`, name: true},
	"ingress.tls[].hosts[]":            {values: `{` + textFieldsIngress + `"tls":[{"secretName":"s","hosts":[$T]}]}}`, name: true},

	"otel.endpoint":                       {values: `{"otel":{"endpoint":$T}}`},
	"env.AUTHN_DEBUG":                     {values: `{"env":{"AUTHN_DEBUG":$T}}`},
	"env.AUTHN_KUBECONFIG_CLUSTER_NAME":   {values: `{"env":{"AUTHN_KUBECONFIG_CLUSTER_NAME":$T}}`},
	"env.AUTHN_KUBECONFIG_CRT_EXPIRES_IN": {values: `{"env":{"AUTHN_KUBECONFIG_CRT_EXPIRES_IN":$T}}`},
	"env.AUTHN_KUBECONFIG_SERVER_URL":     {values: `{"env":{"AUTHN_KUBECONFIG_SERVER_URL":$T}}`},
	"env.AUTHN_CORS":                      {values: `{"env":{"AUTHN_CORS":$T}}`},
	"env.AUTHN_SERVICE_CRT_EXPIRES_IN":    {values: `{"env":{"AUTHN_SERVICE_CRT_EXPIRES_IN":$T}}`},
	"env.AUTHN_CRT_RENEWAL_THRESHOLD":     {values: `{"env":{"AUTHN_CRT_RENEWAL_THRESHOLD":$T}}`},
	"env.AUTHN_CRT_RENEWAL_ENABLED":       {values: `{"env":{"AUTHN_CRT_RENEWAL_ENABLED":$T}}`},
	"env.*":                               {values: `{"env":{"EXTRA":$T}}`},

	"jwt.signKeySecretName":         {values: `{"jwt":{"signKeySecretName":$T}}`, name: true},
	"jwt.signKeySecretKey":          {values: `{"jwt":{"signKeySecretKey":$T}}`, name: true},
	"jwt.mountPath":                 {values: `{"jwt":{"mountPath":$T}}`, name: true},
	"jwt.kid":                       {values: `{"jwt":{"kid":$T}}`},
	"jwt.previousKeys[].kid":        {values: `{` + textFieldsPrevious + `"kid":$T,"secretName":"s"}]}}`, name: true},
	"jwt.previousKeys[].secretName": {values: `{` + textFieldsPrevious + `"kid":"k","secretName":$T}]}}`, name: true},
	"jwt.previousKeys[].secretKey":  {values: `{` + textFieldsPrevious + `"kid":"k","secretName":"s","secretKey":$T}]}}`, name: true},
}

// schemaStrings lists every string of the schema: "[]" is an item of a list,
// ".*" a value of a free map.
func schemaStrings(node map[string]any, path string) []string {
	var out []string
	if node["type"] == "string" {
		out = append(out, path)
	}
	props, _ := node["properties"].(map[string]any)
	for k, v := range props {
		p := k
		if path != "" {
			p = path + "." + k
		}
		out = append(out, schemaStrings(v.(map[string]any), p)...)
	}
	if items, ok := node["items"].(map[string]any); ok {
		out = append(out, schemaStrings(items, path+"[]")...)
	}
	if free, ok := node["additionalProperties"].(map[string]any); ok {
		out = append(out, schemaStrings(free, path+".*")...)
	}
	return out
}

// expandJSON replaces every string that holds JSON with what it holds, and
// drops the checksum annotations, which change with any text.
func expandJSON(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			if !strings.HasPrefix(k, "checksum/") {
				out[k] = expandJSON(e)
			}
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = expandJSON(e)
		}
		return out
	case string:
		s := strings.TrimSuffix(strings.TrimSpace(x), ".map(p, p.lowerAscii())")
		var j any
		if (strings.HasPrefix(s, "[") || strings.HasPrefix(s, "{")) && json.Unmarshal([]byte(s), &j) == nil {
			return expandJSON(j)
		}
	}
	return v
}

// replaceMark puts text where mark is, in every key and string, and counts the
// places. In a CEL expression a text is written as a quoted string.
func replaceMark(v any, key, mark, text string, n *int) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, e := range x {
			*n += strings.Count(k, mark)
			out[strings.ReplaceAll(k, mark, text)] = replaceMark(e, k, mark, text, n)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = replaceMark(e, "", mark, text, n)
		}
		return out
	case string:
		*n += strings.Count(x, mark)
		if key == "expression" {
			q := strconv.Quote(text)
			return strings.ReplaceAll(x, mark, q[1:len(q)-1])
		}
		return strings.ReplaceAll(x, mark, text)
	}
	return v
}

func TestChartTextFields(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "helm", "authn", "values.schema.json"))
	require.NoError(t, err)
	var schema map[string]any
	require.NoError(t, json.Unmarshal(b, &schema))
	listed := make([]string, 0, len(textFields))
	for path := range textFields {
		listed = append(listed, path)
	}
	require.ElementsMatch(t, schemaStrings(schema, ""), listed, "every string of the schema is listed in textFields")

	render := func(t *testing.T, values, text string, flags ...string) (string, error) {
		t.Helper()
		j, err := json.Marshal(text)
		require.NoError(t, err)
		file := filepath.Join(t.TempDir(), "values.json")
		require.NoError(t, os.WriteFile(file, []byte(strings.ReplaceAll(values, "$T", string(j))), 0o644))
		return renderChartWith(t, append([]string{"--kube-version", "1.34.0", "-f", file}, flags...))
	}
	parse := func(t *testing.T, out string) any {
		t.Helper()
		var all []any
		for _, d := range docs(t, out) {
			all = append(all, d)
		}
		return expandJSON(all)
	}
	const mark = "zzmark"
	texts := []string{"123", "true", "a # b", "a: b", "a\nb: c"}
	// The keys of env are texts too.
	cases := map[string]textField{"the keys of env": {values: `{"env":{$T:"v"}}`}}
	for path, f := range textFields {
		cases[path] = f
	}
	for path, f := range cases {
		t.Run(path, func(t *testing.T) {
			if f.name {
				out, err := render(t, f.values, "not a name")
				require.Error(t, err, out)
				last := strings.TrimSuffix(path[strings.LastIndex(path, ".")+1:], "[]")
				assert.Contains(t, out, last)
			}
			var marked any
			for _, text := range texts {
				out, err := render(t, f.values, text, "--skip-schema-validation")
				if err != nil && f.refusal != "" {
					assert.Contains(t, out, f.refusal, "%q", text)
					continue
				}
				require.NoError(t, err, "%q: %s", text, out)
				if marked == nil {
					m, err := render(t, f.values, mark, "--skip-schema-validation")
					require.NoError(t, err, m)
					marked = parse(t, m)
				}
				n := 0
				want := replaceMark(marked, "", mark, text, &n)
				assert.Equal(t, f.unwritten, n == 0, "%q is written in %d places", text, n)
				assert.Equal(t, want, parse(t, out), "%q", text)
			}
		})
	}
}
