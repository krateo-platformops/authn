package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/krateo-platformops/authn/apis/core"
	"github.com/krateo-platformops/authn/internal/auditlog"
	"github.com/krateo-platformops/authn/internal/routes"
	"github.com/krateo-platformops/authn/internal/routes/discovery"
	"github.com/krateo-platformops/authn/internal/routes/exchange"
	"github.com/krateo-platformops/authn/internal/routes/openapi"
	"github.com/krateo-platformops/authn/internal/routes/token"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/client-go/rest"
)

const (
	surfaceBase   = "https://authn.example.test"
	surfaceSecret = "surface-client-secret-91ac" // gitleaks:allow
)

// oauthRoutes is the route table with one OAuth client declared (or none),
// behind an apiserver that holds that client's secret digest.
func oauthRoutes(t *testing.T, clients bool) []routes.Route {
	t.Helper()
	all, err := buildRoutes(oauthOptions(t, clients))
	require.NoError(t, err)
	return all
}

func oauthOptions(t *testing.T, clients bool) routeOptions {
	t.Helper()
	t.Setenv("POD_NAMESPACE", "krateo-system")
	sum := sha256.Sum256([]byte(surfaceSecret))
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"kind":"Secret","apiVersion":"v1","metadata":{"name":"c"},"data":{"secretHash":%q}}`,
			base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString(sum[:]))))
	}))
	t.Cleanup(api.Close)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	healthy := int32(1)
	o := routeOptions{
		RestConfig: &rest.Config{Host: api.URL}, Generator: &mintCounter{}, PrivateKey: key, KeyID: "k",
		JwtDuration: time.Hour, ServiceAccountAudience: "authn", SelfUsername: "authn",
		SnowplowURL: "http://127.0.0.1:1", Healthy: &healthy, Version: "test", ServiceName: "authn",
		PublicURL: surfaceBase,
		// The break-glass exchange is part of the described surface.
		PAM: &PAMConfig{CredentialsNamespace: "krateo-pam-credentials", Grants: noGrants{}, Store: noStore{}, Issuer: noIssuer{}},
		// So is the audience exchange.
		AudienceExchange: &exchange.Config{Audiences: []exchange.Audience{{Audience: "krateo-test", TTL: time.Minute, StepUpMaxAge: time.Minute}}},
		// And moving a username.
		UsernameMove: &UsernameMoveConfig{Record: func(*http.Request, auditlog.MoveRecord) {}},
	}
	if clients {
		o.OAuthClients = []token.Client{{ClientID: "ci", Username: "ci", Groups: []string{"ci"}, Principal: "service",
			SecretRef: &core.SecretKeySelector{Name: "c", Namespace: "krateo-system", Key: "secretHash"}, MaxTokenTTL: "10m"}}
		cfg, err := token.ParseConfig(mustMarshal(t, map[string]any{"clients": o.OAuthClients}))
		require.NoError(t, err)
		o.OAuthClients = cfg.Clients
	}
	return o
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

// The discovery document names only routes authn serves, with the method they
// are served under. It is RFC 8414 metadata: its issuer is the public URL.
func TestDiscoveryNamesRealRoutes(t *testing.T) {
	all := oauthRoutes(t, true)
	h := routes.Serve(all, testLogger())
	served := map[string]string{} // path -> method
	for _, r := range all {
		served[r.Pattern()] = r.Method()
	}

	rec := get(h, "/.well-known/oauth-authorization-server")
	require.Equal(t, http.StatusOK, rec.Code)
	var doc map[string]any
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &doc))

	pathOf := func(v any) string {
		s, _ := v.(string)
		require.True(t, strings.HasPrefix(s, surfaceBase), "%v is not under the public URL", v)
		return strings.TrimPrefix(s, surfaceBase)
	}
	assert.Equal(t, http.MethodGet, served[pathOf(doc["jwks_uri"])], "jwks_uri")
	assert.Equal(t, "/.well-known/jwks.json", pathOf(doc["jwks_uri"]))
	assert.Equal(t, http.MethodPost, served[pathOf(doc["token_endpoint"])], "token_endpoint")
	assert.Equal(t, "/token", pathOf(doc["token_endpoint"]))
	assert.Equal(t, http.MethodGet, served[pathOf(doc["x-krateo-openapi"])])
	logins := doc["x-krateo-login-endpoints"].(map[string]any)
	require.NotEmpty(t, logins)
	want := map[string]string{"strategies": "GET /strategies", "basic": "GET /basic/login", "ldap": "POST /ldap/login",
		"oauth": "GET /oauth/login", "oidc": "GET /oidc/login", "oidcStepUp": "POST /oidc/stepup"}
	assert.Len(t, logins, len(want))
	for name, v := range logins {
		p := pathOf(v)
		assert.Equal(t, want[name], served[p]+" "+p, "login endpoint %s", name)
	}

	assert.Equal(t, []any{"client_credentials"}, doc["grant_types_supported"])
	assert.Equal(t, []any{"client_secret_basic", "client_secret_post", "private_key_jwt"}, doc["token_endpoint_auth_methods_supported"])
	// authn issues no ID token, so nothing OpenID Connect is advertised.
	for k := range doc {
		assert.NotContains(t, k, "id_token", "authn issues no ID token")
		assert.NotContains(t, k, "userinfo", "authn serves no userinfo endpoint")
	}
	assert.Equal(t, surfaceBase, doc["issuer"], "RFC 8414: the issuer is this installation's URL")
	assert.Equal(t, []any{}, doc["response_types_supported"], "no authorization endpoint")
	assert.Contains(t, doc["token_endpoint_auth_signing_alg_values_supported"], "RS256")

	// A token the token endpoint really issues is verified by the key set the
	// document points at; its iss is the shared constant, not the issuer.
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(url.Values{"grant_type": {"client_credentials"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("ci", surfaceSecret)
	tr := httptest.NewRecorder()
	h.ServeHTTP(tr, req)
	require.Equal(t, http.StatusOK, tr.Code, tr.Body.String())
	var tb struct {
		AccessToken string `json:"access_token"`
	}
	require.NoError(t, json.Unmarshal(tr.Body.Bytes(), &tb))
	parsed, _, err := jwt.NewParser().ParseUnverified(tb.AccessToken, jwt.MapClaims{})
	require.NoError(t, err)
	iss, _ := parsed.Claims.(jwt.MapClaims).GetIssuer()
	assert.Equal(t, "krateo.io", iss)
}

// With no client declared, the document advertises no token endpoint, grant or
// authentication method: only what is implemented.
func TestDiscoveryWithoutClientsAdvertisesNoTokenEndpoint(t *testing.T) {
	h := routes.Serve(oauthRoutes(t, false), testLogger())
	var doc map[string]any
	require.NoError(t, json.Unmarshal(get(h, "/.well-known/oauth-authorization-server").Body.Bytes(), &doc))
	for _, k := range []string{"token_endpoint", "grant_types_supported", "token_endpoint_auth_methods_supported", "token_endpoint_auth_signing_alg_values_supported"} {
		assert.NotContains(t, doc, k)
	}
	assert.Contains(t, doc, "jwks_uri")

	// And /token refuses everything.
	req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader("grant_type=client_credentials"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth("ci", surfaceSecret)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// No public URL: no issuer, so nothing to publish.
	o := routeOptions{}
	assert.Equal(t, map[string]any{}, discovery.Document(discoveryOptions(o)))
}

// specOperations is every "METHOD /path" the OpenAPI document describes.
func specOperations(t *testing.T, raw []byte) (map[string]bool, map[string]any) {
	t.Helper()
	var spec map[string]any
	require.NoError(t, json.Unmarshal(raw, &spec))
	ops := map[string]bool{}
	for p, item := range spec["paths"].(map[string]any) {
		for m := range item.(map[string]any) {
			ops[strings.ToUpper(m)+" "+p] = true
		}
	}
	return ops, spec
}

// routeDiff is what the route table has that the spec lacks, and the reverse.
func routeDiff(all []routes.Route, spec map[string]bool) (missing, extra []string) {
	table := map[string]bool{}
	for _, r := range all {
		table[r.Method()+" "+r.Pattern()] = true
	}
	for k := range table {
		if !spec[k] {
			missing = append(missing, k)
		}
	}
	for k := range spec {
		if !table[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return
}

// The OpenAPI document describes every route authn serves publicly, and
// nothing it doesn't: a route added to the table fails here until the document
// describes it.
func TestOpenAPIMatchesTheRouteTable(t *testing.T) {
	all := oauthRoutes(t, true)
	h := routes.Serve(all, testLogger())

	// The document served is the embedded one.
	rec := get(h, "/openapi.json")
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	assert.JSONEq(t, string(openapi.Document()), rec.Body.String())

	ops, _ := specOperations(t, rec.Body.Bytes())
	missing, extra := routeDiff(all, ops)
	assert.Empty(t, missing, "routes the OpenAPI document (go/authn/internal/routes/openapi/openapi.json) does not describe")
	assert.Empty(t, extra, "operations the OpenAPI document describes that authn does not serve")

	// The internal listener's routes are not in the public document.
	for _, r := range buildInternalRoutes(func() routeOptions { o := oauthOptions(t, true); o.InternalTLS = true; return o }()) {
		assert.False(t, ops[r.Method()+" "+r.Pattern()], "internal route %s %s is in the public spec", r.Method(), r.Pattern())
	}
}

// The internal document describes every route of the internal listener, with
// TLS, and nothing else. It is marked as internal, and the public listener
// doesn't serve it.
func TestInternalOpenAPIMatchesTheRouteTable(t *testing.T) {
	o := oauthOptions(t, true)
	o.InternalTLS = true
	o.RetireRecord = func(*http.Request, auditlog.RetireRecord) {} // described although it isn't served yet
	all := buildInternalRoutes(o)

	rec := get(routes.Serve(all, testLogger()), openapi.InternalPath)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "application/json", rec.Header().Get("Content-Type"))
	assert.JSONEq(t, string(openapi.InternalDocument()), rec.Body.String())

	ops, spec := specOperations(t, rec.Body.Bytes())
	missing, extra := routeDiff(all, ops)
	assert.Empty(t, missing, "routes the internal OpenAPI document (go/authn/internal/routes/openapi/openapi-internal.json) does not describe")
	assert.Empty(t, extra, "operations the internal OpenAPI document describes that the internal listener does not serve")
	assert.Equal(t, true, spec["x-internal"])

	public := get(routes.Serve(oauthRoutes(t, true), testLogger()), openapi.InternalPath)
	assert.Equal(t, http.StatusNotFound, public.Code, "the public listener must not serve the internal document")
}

// The check catches both directions.
func TestOpenAPIGuardCatchesADrift(t *testing.T) {
	all := oauthRoutes(t, true)
	ops, _ := specOperations(t, openapi.Document())

	missing, _ := routeDiff(append(all, leakyRoute{}), ops)
	assert.Equal(t, []string{"GET /leaky"}, missing, "a registered route missing from the spec is caught")

	delete(ops, "POST /token")
	missing, _ = routeDiff(all, ops)
	assert.Equal(t, []string{"POST /token"}, missing)

	ops["GET /ghost"] = true
	_, extra := routeDiff(all, ops)
	assert.Equal(t, []string{"GET /ghost"}, extra, "a spec operation with no route is caught")
}

// Both documents are OpenAPI 3.1, declare the schemes they use, and every
// reference and security requirement resolves.
func TestOpenAPIDocumentIsWellFormed(t *testing.T) {
	t.Run("public", func(t *testing.T) { wellFormed(t, openapi.Document(), "bearer", "basic") })
	t.Run("internal", func(t *testing.T) { wellFormed(t, openapi.InternalDocument(), "bearer") })
}

func wellFormed(t *testing.T, document []byte, declared ...string) {
	t.Helper()
	_, spec := specOperations(t, document)
	assert.True(t, strings.HasPrefix(spec["openapi"].(string), "3.1."), "OpenAPI 3.1")
	assert.NotEmpty(t, spec["info"].(map[string]any)["title"])
	comps := spec["components"].(map[string]any)
	schemes := comps["securitySchemes"].(map[string]any)
	require.Len(t, schemes, len(declared))
	for _, scheme := range declared {
		assert.Equal(t, map[string]any{"type": "http", "scheme": scheme}, trimDescription(schemes[scheme]))
	}

	for _, ref := range refs(string(document)) {
		name, ok := strings.CutPrefix(ref, "#/components/schemas/")
		require.True(t, ok, ref)
		assert.Contains(t, comps["schemas"], name, "dangling $ref %s", ref)
	}

	ids := map[string]bool{}
	for p, item := range spec["paths"].(map[string]any) {
		for m, o := range item.(map[string]any) {
			op := o.(map[string]any)
			where := m + " " + p
			assert.NotEmpty(t, op["responses"], where)
			assert.NotEmpty(t, op["summary"], where)
			id, _ := op["operationId"].(string)
			assert.NotEmpty(t, id, where)
			assert.False(t, ids[id], "duplicate operationId %s", id)
			ids[id] = true
			for _, req := range op["security"].([]any) {
				for name := range req.(map[string]any) {
					assert.Contains(t, schemes, name, where)
				}
			}
		}
	}
}

func trimDescription(v any) map[string]any {
	m := v.(map[string]any)
	out := map[string]any{}
	for k, x := range m {
		if k != "description" {
			out[k] = x
		}
	}
	return out
}

func refs(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, `"$ref": "`)[1:] {
		out = append(out, part[:strings.Index(part, `"`)])
	}
	return out
}
