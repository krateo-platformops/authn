// Package openapi serves authn's OpenAPI 3.1 documents: the public listeners'
// at GET /openapi.json, the internal listener's at GET /openapi-internal.json,
// there only. Both are hand-written and embedded; tests in package main fail
// when a route of a listener is missing from its document, or a document
// describes one that listener doesn't serve.
package openapi

import (
	_ "embed"
	"net/http"

	"github.com/krateo-platformops/authn/internal/routes"
)

const (
	// Path is where the public document is served.
	Path = "/openapi.json"
	// InternalPath is where the internal listener's is. It differs from Path,
	// so that no path of the internal listener is one of the public surface.
	InternalPath = "/openapi-internal.json"
)

//go:embed openapi.json
var document []byte

//go:embed openapi-internal.json
var internalDocument []byte

// Document is the public OpenAPI document.
func Document() []byte { return append([]byte(nil), document...) }

// InternalDocument is the internal listener's OpenAPI document.
func InternalDocument() []byte { return append([]byte(nil), internalDocument...) }

// Route serves the public document.
func Route() routes.Route { return &route{name: "openapi", path: Path, document: document} }

// InternalRoute serves the internal document, for the internal listener only.
func InternalRoute() routes.Route {
	return &route{name: "openapi.internal", path: InternalPath, document: internalDocument}
}

type route struct {
	name, path string
	document   []byte
}

func (r *route) Name() string    { return r.name }
func (r *route) Pattern() string { return r.path }
func (r *route) Method() string  { return http.MethodGet }
func (r *route) Handler() http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=300")
		_, _ = w.Write(r.document)
	}
}
