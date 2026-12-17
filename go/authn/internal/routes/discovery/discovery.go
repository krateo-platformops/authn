// Package discovery serves GET /.well-known/oauth-authorization-server:
// OAuth 2.0 Authorization Server Metadata (RFC 8414), where a client finds
// the token endpoint, the keys that verify the tokens and the browser login
// routes. authn issues access tokens only, never an ID token, so this is not an
// OpenID Connect discovery document and says nothing OpenID Connect: it
// advertises only what authn implements.
package discovery

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/krateo-platformops/authn/internal/routes"
)

const (
	// Path is the metadata's location (RFC 8414 §3: the well-known URI
	// suffix, appended to an issuer that has no path).
	Path = "/.well-known/oauth-authorization-server"
)

// Login is a browser login route, as the vendor extension lists it.
type Login struct {
	// Name is the key in the extension.
	Name string
	// Path is the route's path.
	Path string
}

// Options is what the document says.
type Options struct {
	// BaseURL is the public URL authn is served at, without a trailing slash:
	// the document's endpoints are absolute under it. Empty omits every
	// endpoint, since a relative one is no discovery.
	BaseURL string
	// JWKSPath is the key set's path.
	JWKSPath string
	// TokenPath is the token endpoint's path, "" when no client is declared:
	// the token endpoint, grants and authentication methods are then left
	// out.
	TokenPath string
	// AuthMethods and SigningAlgs are the token endpoint's client
	// authentication methods, and the algorithms of a private_key_jwt
	// assertion.
	AuthMethods []string
	SigningAlgs []string
	// GrantTypes are the grants the token endpoint supports.
	GrantTypes []string
	// Logins are the browser login routes and StrategiesPath the list of
	// them, in the vendor extension.
	Logins         []Login
	StrategiesPath string
	// OpenAPIPath is the OpenAPI document's path.
	OpenAPIPath string
}

// Document builds the document. Its issuer (RFC 8414 §2) is the public URL
// authn is served at, which is the identifier of this installation. It is not
// the "iss" claim of the tokens, which is the same constant in every
// installation; nothing here promises the two are equal.
func Document(o Options) map[string]any {
	if o.BaseURL == "" {
		// An issuer is an https URL: with none, there is nothing to publish.
		return map[string]any{}
	}
	u := func(p string) string { return strings.TrimRight(o.BaseURL, "/") + p }
	doc := map[string]any{
		"issuer":   strings.TrimRight(o.BaseURL, "/"),
		"jwks_uri": u(o.JWKSPath),
		// No authorization endpoint: no grant here uses one.
		"response_types_supported": []string{},
	}
	if o.TokenPath != "" {
		doc["token_endpoint"] = u(o.TokenPath)
		doc["grant_types_supported"] = o.GrantTypes
		doc["token_endpoint_auth_methods_supported"] = o.AuthMethods
		doc["token_endpoint_auth_signing_alg_values_supported"] = o.SigningAlgs
	}
	login := map[string]string{"strategies": u(o.StrategiesPath)}
	for _, l := range o.Logins {
		login[l.Name] = u(l.Path)
	}
	// A vendor extension: the routes a browser signs in with, which are not
	// OAuth endpoints.
	doc["x-krateo-login-endpoints"] = login
	doc["x-krateo-openapi"] = u(o.OpenAPIPath)
	return doc
}

// Route serves the document, computed once.
func Route(o Options) routes.Route {
	body, err := json.Marshal(Document(o))
	if err != nil {
		body = []byte(`{}`)
	}
	return &route{body: append(body, '\n')}
}

type route struct{ body []byte }

func (r *route) Name() string    { return "discovery" }
func (r *route) Pattern() string { return Path }
func (r *route) Method() string  { return http.MethodGet }
func (r *route) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(r.body)
	}
}
