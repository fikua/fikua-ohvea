// Package httpapi exposes the issuer's JSON API: OID4VCI Credential
// Issuer metadata, the nonce and credential endpoints, and issuance
// triggering/listing. Credential configurations are sourced from
// fikua-lab-attestation-registry via internal/credentialconfig.
//
// The OAuth2 endpoints this used to serve (PAR, authorize, token, and the
// identification flow behind them) moved to fikua-lab-idp; the metadata
// document below now points wallets there via authorization_servers.
package httpapi

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/credentialconfig"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/health"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/issuance"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oid4vci"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
)

// Handler serves the issuer's JSON API.
type Handler struct {
	baseURL string
	// authServerURL is the authorization server (fikua-lab-idp) wallets
	// are sent to for the authorization_code flow, advertised as this
	// issuer's authorization_servers entry.
	authServerURL   string
	cache           *registryclient.Cache
	issuableSchemes []string
	issuerKey       *fikuacrypto.SigningKey
	issuance        *issuance.Service
	openAPISpec     []byte
}

// NewHandler builds an httpapi Handler. authServerURL is the
// authorization server this issuer delegates the OAuth2 flow to; cache is
// the attestation-registry scheme cache this issuer builds its credential
// configurations from; issuableSchemes is the explicit allowlist of
// scheme ids to build configurations for (the registry may define schemes
// this issuer isn't meant to issue); issuerKey signs credentials and
// serves the JWK Set; issuanceService implements the OID4VCI flows;
// openAPISpec is served at /openapi.yaml and rendered by /swagger.
func NewHandler(baseURL, authServerURL string, cache *registryclient.Cache, issuableSchemes []string, issuerKey *fikuacrypto.SigningKey, issuanceService *issuance.Service, openAPISpec []byte) *Handler {
	return &Handler{baseURL: baseURL, authServerURL: authServerURL, cache: cache, issuableSchemes: issuableSchemes, issuerKey: issuerKey, issuance: issuanceService, openAPISpec: openAPISpec}
}

// Routes registers this handler's endpoints on mux.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /health", h.health)
	mux.HandleFunc("GET /.well-known/openid-credential-issuer", h.credentialIssuerMetadata)
	mux.HandleFunc("GET /oid4vci/v1/jwks", h.jwks)
	mux.HandleFunc("GET /oid4vci/v1/issuance", h.listIssuanceRecords)
	mux.HandleFunc("POST /oid4vci/v1/issuance", h.triggerIssuance)
	// Consumed by fikua-lab-idp at /authorize, to resolve a credential
	// offer's issuer_state back to the record that produced it — the one
	// lookup the authorization server cannot do on its own now that the
	// record store lives only here.
	mux.HandleFunc("GET /oid4vci/v1/issuance/by-issuer-state/{issuerState}", h.issuanceByIssuerState)
	mux.HandleFunc("GET /oid4vci/v1/credential-offer/{id}", h.credentialOffer)
	mux.HandleFunc("POST /oid4vci/v1/nonce", h.nonce)
	mux.HandleFunc("POST /oid4vci/v1/credential", h.credential)
	mux.HandleFunc("POST /oid4vci/v1/notification", h.notification)
	mux.HandleFunc("GET /oid4vci/v1/status-list/{listID}", h.statusList)
	mux.HandleFunc("POST /oid4vci/v1/issuance/{id}/revoke", h.revokeIssuance)
	mux.HandleFunc("GET /openapi.yaml", h.openAPISpecHandler)
	mux.HandleFunc("GET /swagger", h.swaggerUI)
}

func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	health.Handler("", map[string]health.Check{"cache:fresh": func(context.Context) error {
		if h.cache.Stale() {
			return health.ErrWarn
		}
		return nil
	}})(w, r)
}

func (h *Handler) credentialIssuerMetadata(w http.ResponseWriter, r *http.Request) {
	configs := make(map[string]any)
	for _, schemeID := range h.issuableSchemes {
		def, ok := h.cache.Get(schemeID)
		if !ok {
			continue // logged at startup instead of per-request; see main.go
		}
		for id, cfg := range credentialconfig.Build(def) {
			configs[id] = cfg
		}
	}
	metadata := oid4vci.BuildCredentialIssuerMetadata(h.baseURL, h.authServerURL, configs)
	writeJSON(w, http.StatusOK, metadata)
}

// issuanceByIssuerState resolves a credential offer's issuer_state to the
// issuance record it was created for. Called by fikua-lab-idp during
// /authorize; 404 is an ordinary answer (a wallet may send a stale
// issuer_state, or none at all), which is why it returns bare JSON rather
// than an OAuth2 error body.
func (h *Handler) issuanceByIssuerState(w http.ResponseWriter, r *http.Request) {
	rec, ok := h.issuance.FindByIssuerState(r.PathValue("issuerState"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": rec.ID})
}

// credentialOffer resolves a by-reference credential_offer_uri (from
// TriggerIssuance) to the Credential Offer JSON it points at.
func (h *Handler) credentialOffer(w http.ResponseWriter, r *http.Request) {
	offerJSON, ok := h.issuance.GetCredentialOffer(r.PathValue("id"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(offerJSON))
}

// notification implements the OID4VCI 1.0 Final §10.1 Notification
// Endpoint as a no-op: this issuer's credential responses never set
// notification_id (immediate, single-credential issuance only), so there
// is nothing to look up or track yet — a wallet is simply acknowledged so
// it doesn't error out following the metadata this issuer advertises.
func (h *Handler) notification(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
