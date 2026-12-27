// Package httpapi exposes this service's endpoints: the OID4VP Verifier's
// own /oid4vp/v1/* endpoints. (The OpenID Provider's /oidc/v1/* routes are
// mounted directly by cmd/idp, since they belong to internal/oidcserver.)
package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/fikua/fikua-ohvea/internal/platform/health"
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
	clients  APIClients // nil: the API is open (tests, local runs)
}

// APIClients knows the applications that may create a session, and for which
// intended uses.
type APIClients interface {
	AuthenticateAPI(clientID, secret, intendedUse string) (known, allowed bool)
}

// WithClients closes the creation of sessions to every other application (ARF
// 3.0 RPI_08): the result of a session goes only to the one that made it.
func (h *Handler) WithClients(clients APIClients) *Handler {
	h.clients = clients
	return h
}

func (h *Handler) allowed(r *http.Request, intendedUse string) error {
	if h.clients == nil {
		return nil
	}
	id, secret, _ := r.BasicAuth()
	known, allowed := h.clients.AuthenticateAPI(id, secret, intendedUse)
	switch {
	case !known:
		return oauth2.Unauthorized(oauth2.InvalidClient, "Unknown client or wrong secret")
	case !allowed:
		return oauth2.BadRequest(oauth2.InvalidRequest, "The intended use is not one of this client")
	}
	return nil
}

// NewHandler builds an httpapi Handler. verifierService implements the
// OID4VP Verifier, and may be nil (see the Handler.verifier field).
func NewHandler(verifierService *verifier.Service) *Handler {
	return &Handler{verifier: verifierService}
}

// Routes registers this handler's endpoints on mux.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /health", h.health)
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
	var exc *oauth2.Exception
	if !errors.As(err, &exc) {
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
