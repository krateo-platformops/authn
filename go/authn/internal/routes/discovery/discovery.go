// Package discovery serves GET /.well-known/openid-configuration: where a
// client finds the token endpoint, the keys that verify the tokens and the
// browser login routes. It advertises only what authn implements.
package discovery

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/krateo-platformops/authn/internal/routes"
)

const (
	// Path is the discovery document's location (OpenID Connect Discovery 1.0
	// §4).
	Path = "/.well-known/openid-configuration"

	// Issuer is the "iss" of every token authn signs (plumbing's jwtutil sets
	// it); TestIssuerIsTheTokensIss pins that the two agree. It is not a URL
	// authn is served at.
	Issuer = "krateo.io"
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

// Document builds the document.
func Document(o Options) map[string]any {
	doc := map[string]any{
		"issuer":                                Issuer,
		"id_token_signing_alg_values_supported": []string{"RS256"},
	}
	if o.BaseURL == "" {
		return doc
	}
	u := func(p string) string { return strings.TrimRight(o.BaseURL, "/") + p }
	doc["jwks_uri"] = u(o.JWKSPath)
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
