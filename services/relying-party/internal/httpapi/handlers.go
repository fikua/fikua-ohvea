// Package httpapi exposes this service's endpoints: the OID4VP Verifier's
// own /oid4vp/v1/* endpoints. (The OpenID Provider's /oidc/v1/* routes are
// mounted directly by cmd/idp, since they belong to internal/oidcserver.)
package httpapi

import (
	"encoding/json"
	"net/http"

	"github.com/fikua/fikua-ohvea/services/relying-party/internal/health"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
)

// Handler serves the Verifier's JSON API.
type Handler struct {
	// verifier is nil when no OID4VP Verifier access certificate is
	// configured (no access-key.pem) — in that case Routes registers no
	// /oid4vp/v1/* endpoints at all, rather than serving ones that would
	// fail on their first signature. See cmd/idp/main.go.
	verifier *verifier.Service
}

// NewHandler builds an httpapi Handler. verifierService implements the
// OID4VP Verifier, and may be nil (see the Handler.verifier field).
func NewHandler(verifierService *verifier.Service) *Handler {
	return &Handler{verifier: verifierService}
}

// Routes registers this handler's endpoints on mux.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /health", h.health)
	mux.HandleFunc("GET /swagger", h.swaggerUI)
	mux.HandleFunc("GET /openapi.yaml", h.openAPISpecHandler)

	if h.verifier != nil {
		// The OID4VP Verifier's own endpoints, at the same paths the Java
		// fikua-verifier module served them from so existing wallet deep
		// links and frontend polls survive the port. Two of the four are
		// wallet-facing (request, response); the other two belong to the
		// verification frontend.
		mux.HandleFunc("POST "+verifier.APIPrefix+"/session", h.oid4vpCreateSession)
		mux.HandleFunc("GET "+verifier.APIPrefix+"/request/{id}", h.oid4vpRequestObject)
		mux.HandleFunc("POST "+verifier.APIPrefix+"/request/{id}", h.oid4vpRequestObject)
		mux.HandleFunc("POST "+verifier.APIPrefix+"/response", h.oid4vpResponse)
		mux.HandleFunc("GET "+verifier.APIPrefix+"/result/{id}", h.oid4vpResult)
	}
}

func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	health.Handler("", nil)(w, r)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeOAuthError(w http.ResponseWriter, err error) {
	exc, ok := err.(*oauth2.Exception)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, oauth2.Error{Code: oauth2.InvalidRequest, Description: err.Error()})
		return
	}
	writeJSON(w, exc.HTTPStatus, exc.Err)
}

// parseForm parses a form-urlencoded request body into a plain map,
// taking the first value per key and dropping empty-valued keys.
func parseForm(r *http.Request) (map[string]string, error) {
	if err := r.ParseForm(); err != nil {
		return nil, err
	}
	form := make(map[string]string, len(r.PostForm))
	for k, values := range r.PostForm {
		if len(values) > 0 && values[0] != "" {
			form[k] = values[0]
		}
	}
	return form, nil
}
