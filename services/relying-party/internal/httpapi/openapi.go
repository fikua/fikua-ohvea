package httpapi

import (
	_ "embed"
	"net/http"
)

// openAPISpec is this service's OpenAPI 3.0 spec (source of truth:
// docs/openapi.yaml, copied here so it can be embedded).
//
//go:embed openapi.yaml
var openAPISpec []byte

// openAPISpecHandler serves the embedded OpenAPI spec. The Ohvea explorer
// (web/explorer) shows it; the service has no API docs page of its own.
func (h *Handler) openAPISpecHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml")
	_, _ = w.Write(openAPISpec)
}
