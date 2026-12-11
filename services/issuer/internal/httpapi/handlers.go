// Package httpapi exposes the issuer's JSON API: OID4VCI Credential
// Issuer metadata, the nonce and credential endpoints, issuance
// triggering/listing, and the endpoints of the in-process OAuth 2.0
// Authorization Server (RFC 8414 metadata, PAR, authorize, token, and the
// end-user identification flow behind /authorize). Credential
// configurations are sourced from fikua-lab-attestation-registry via
// internal/credentialconfig.
package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/authserver"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/credentialconfig"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/health"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/issuance"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oid4vci"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
)

// Handler serves the issuer's JSON API.
type Handler struct {
	baseURL         string
	cache           *registryclient.Cache
	issuableSchemes []string
	issuerKey       *fikuacrypto.SigningKey
	issuance        *issuance.Service
	openAPISpec     []byte
	// authServer and authServerKey are the in-process OAuth 2.0
	// Authorization Server and its access-token signing key (whose public
	// JWK Set is served at /oid4vci/v1/as/jwks).
	authServer    *authserver.Service
	authServerKey *fikuacrypto.SigningKey
}

// NewHandler builds an httpapi Handler. authServer is the in-process
// authorization server and authServerKey its access-token signing key;
// cache is the attestation-registry scheme cache this issuer builds its credential
// configurations from; issuableSchemes is the explicit allowlist of
// scheme ids to build configurations for (the registry may define schemes
// this issuer isn't meant to issue); issuerKey signs credentials and
// serves the JWK Set; issuanceService implements the OID4VCI flows;
// openAPISpec is served at /openapi.yaml and rendered by /swagger.
func NewHandler(baseURL string, cache *registryclient.Cache, issuableSchemes []string, issuerKey *fikuacrypto.SigningKey, issuanceService *issuance.Service, authServer *authserver.Service, authServerKey *fikuacrypto.SigningKey, openAPISpec []byte) *Handler {
	return &Handler{baseURL: baseURL, cache: cache, issuableSchemes: issuableSchemes, issuerKey: issuerKey, issuance: issuanceService, authServer: authServer, authServerKey: authServerKey, openAPISpec: openAPISpec}
}

// Routes registers this handler's endpoints on mux.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /health", h.health)
	mux.HandleFunc("GET /.well-known/openid-credential-issuer", h.credentialIssuerMetadata)
	mux.HandleFunc("GET /oid4vci/v1/jwks", h.jwks)
	mux.HandleFunc("GET /oid4vci/v1/issuance", h.listIssuanceRecords)
	mux.HandleFunc("POST /oid4vci/v1/issuance", h.triggerIssuance)
	mux.HandleFunc("GET /oid4vci/v1/credential-offer/{id}", h.credentialOffer)
	mux.HandleFunc("POST /oid4vci/v1/nonce", h.nonce)
	mux.HandleFunc("POST /oid4vci/v1/credential", h.credential)
	mux.HandleFunc("POST /oid4vci/v1/notification", h.notification)
	mux.HandleFunc("GET /oid4vci/v1/status-list/{listID}", h.statusList)
	mux.HandleFunc("POST /oid4vci/v1/issuance/{id}/revoke", h.revokeIssuance)
	mux.HandleFunc("GET /openapi.yaml", h.openAPISpecHandler)
	mux.HandleFunc("GET /swagger", h.swaggerUI)

	// The OAuth 2.0 Authorization Server this issuer runs for itself.
	// /jwks lives under /oid4vci/v1/as/ because /oid4vci/v1/jwks is the
	// credential-signing key's.
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", h.authServerMetadata)
	mux.HandleFunc("GET /oid4vci/v1/as/jwks", h.authServerJWKS)
	mux.HandleFunc("POST /oid4vci/v1/par", h.par)
	mux.HandleFunc("GET /oid4vci/v1/authorize", h.authorize)
	mux.HandleFunc("POST /oid4vci/v1/token", h.token)
	// The identification endpoints are same-origin with the UI that
	// calls them (served from web/static/identify/ at /identify/), so
	// they sit at /identify/* rather than under the /oid4vci/v1 prefix
	// the wallet-facing OAuth2 endpoints use. Nothing but that page
	// calls them.
	mux.HandleFunc("GET /identify/claims", h.identifyClaims)
	mux.HandleFunc("POST /identify/complete", h.identifyComplete)
	mux.HandleFunc("POST /identify/reject", h.identifyReject)
}

func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	health.Handler("", map[string]health.Check{"cache:fresh": func(context.Context) error {
		if h.cache.Stale() {
			return health.ErrWarn
		}
		return nil
	}})(w, r)
}

// credentialConfigurations builds credential_configurations_supported from
// the attestation-registry cache, for the issuable schemes only.
func (h *Handler) credentialConfigurations() map[string]any {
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
	return configs
}

// credentialClaims returns the claim metadata of one credential
// configuration (its credential_metadata.claims, as published in the
// Credential Issuer metadata), for the identification form to render.
func (h *Handler) credentialClaims(credentialConfigID string) (json.RawMessage, error) {
	cfg, ok := h.credentialConfigurations()[credentialConfigID]
	if !ok {
		return nil, fmt.Errorf("credential issuer does not offer %q", credentialConfigID)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		CredentialMetadata struct {
			Claims json.RawMessage `json:"claims"`
		} `json:"credential_metadata"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	if parsed.CredentialMetadata.Claims == nil {
		return json.RawMessage("[]"), nil
	}
	return parsed.CredentialMetadata.Claims, nil
}

func (h *Handler) credentialIssuerMetadata(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, oid4vci.BuildCredentialIssuerMetadata(h.baseURL, h.credentialConfigurations()))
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
