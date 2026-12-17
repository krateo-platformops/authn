// Package openapi serves authn's OpenAPI 3.1 document at GET /openapi.json.
// The document is hand-written (openapi.json, embedded); a test in package
// main fails when a route authn serves is missing from it, or it describes one
// authn doesn't serve.
package openapi

import (
	_ "embed"
	"net/http"

	"github.com/krateo-platformops/authn/internal/routes"
)

// Path is where the document is served.
const Path = "/openapi.json"

//go:embed openapi.json
var document []byte

// Document is the OpenAPI document.
func Document() []byte { return append([]byte(nil), document...) }

// Route serves the document.
func Route() routes.Route { return &route{} }

type route struct{}

func (*route) Name() string    { return "openapi" }
func (*route) Pattern() string { return Path }
func (*route) Method() string  { return http.MethodGet }
func (*route) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(document)
	}
}
