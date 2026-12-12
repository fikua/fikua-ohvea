package httpapi

import "net/http"

// openAPISpecHandler serves the embedded OpenAPI spec. The Ohvea explorer
// (web/explorer) shows it; the service has no API docs page of its own.
func (h *Handler) openAPISpecHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml")
	_, _ = w.Write(h.openAPISpec)
}
