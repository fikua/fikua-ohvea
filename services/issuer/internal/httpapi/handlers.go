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
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/fikua/fikua-ohvea/internal/accesscert"
	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/internal/platform/operatorauth"
	"github.com/fikua/fikua-ohvea/internal/registration"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/authserver"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/credentialconfig"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/disclosure"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/issuance"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oid4vci"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
	"github.com/fikua/fikua-ohvea/services/issuer/web"
)

// Handler serves the issuer's JSON API.
type Handler struct {
	baseURL     string
	cache       *registryclient.Cache
	catalogue   *credentialconfig.Catalogue
	issuerKey   *fikuacrypto.SigningKey
	issuance    *issuance.Service
	openAPISpec []byte
	// authServer and authServerKey are the in-process OAuth 2.0
	// Authorization Server and its access-token signing key (whose public
	// JWK Set is served at /oid4vci/v1/as/jwks).
	authServer    *authserver.Service
	authServerKey *fikuacrypto.SigningKey
	// operator guards the operator routes (create an offer, list
	// records, revoke). Closed until ProtectOperatorRoutes sets it.
	operator func(http.HandlerFunc) http.HandlerFunc
	// access signs the metadata; nil without an access certificate.
	access     *accesscert.Key
	registered []*registration.Source
	grants     Grants
	// byPID and selfDeclared: see Identification.
	byPID        map[string]ByPID
	selfDeclared bool
	// wallets and policies: see Inform.
	wallets  WalletNames
	policies disclosure.Policies
}

// NewHandler builds an httpapi Handler. authServer is the in-process
// authorization server and authServerKey its access-token signing key;
// cache is the attestation-registry scheme cache this issuer builds its credential
// configurations from; issuableSchemes is the explicit allowlist of
// scheme ids to build configurations for (the registry may define schemes
// this issuer isn't meant to issue); issuerKey signs credentials and
// serves the JWK Set; issuanceService implements the OID4VCI flows;
// openAPISpec is served at /openapi.yaml.
func NewHandler(baseURL string, cache *registryclient.Cache, issuableSchemes []string, issuerKey *fikuacrypto.SigningKey, issuanceService *issuance.Service, authServer *authserver.Service, authServerKey *fikuacrypto.SigningKey, openAPISpec []byte) *Handler {
	return &Handler{baseURL: baseURL, cache: cache, catalogue: credentialconfig.NewCatalogue(cache, issuableSchemes), issuerKey: issuerKey, issuance: issuanceService, authServer: authServer, authServerKey: authServerKey, openAPISpec: openAPISpec, operator: operatorauth.Closed}
}

// ProtectOperatorRoutes lets only what guard accepts reach the operator
// routes. Call it before Routes.
func (h *Handler) ProtectOperatorRoutes(guard func(http.HandlerFunc) http.HandlerFunc) {
	h.operator = guard
}

// Routes registers this handler's endpoints on mux.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /health", h.health)
	mux.HandleFunc("GET /.well-known/openid-credential-issuer", h.credentialIssuerMetadata)
	mux.HandleFunc("GET /oid4vci/v1/jwks", h.jwks)
	// The operator routes: only an operator's access token opens them.
	mux.HandleFunc("GET /oid4vci/v1/issuance", h.operator(h.listIssuanceRecords))
	mux.HandleFunc("GET /oid4vci/v1/issuance/fields", h.issuanceFields)
	mux.HandleFunc("POST /oid4vci/v1/issuance", h.operator(h.triggerIssuance))
	mux.HandleFunc("GET /oid4vci/v1/credential-offer/{id}", h.credentialOffer)
	mux.HandleFunc("POST /oid4vci/v1/nonce", h.nonce)
	mux.HandleFunc("POST /oid4vci/v1/credential", h.credential)
	mux.HandleFunc("POST /oid4vci/v1/notification", h.notification)
	mux.HandleFunc("GET /oid4vci/v1/status-list/{listID}", h.statusList)
	mux.HandleFunc("POST /oid4vci/v1/issuance/{id}/revoke", h.operator(h.revokeIssuance))
	mux.HandleFunc("POST "+ownRevocationPath, h.revokeOwn)
	mux.HandleFunc("GET /openapi.yaml", h.openAPISpecHandler)

	// The OAuth 2.0 Authorization Server this issuer runs for itself.
	// /jwks lives under /oid4vci/v1/as/ because /oid4vci/v1/jwks is the
	// credential-signing key's.
	mux.HandleFunc("GET /.well-known/oauth-authorization-server", h.authServerMetadata)
	mux.HandleFunc("GET /oid4vci/v1/as/jwks", h.authServerJWKS)
	mux.HandleFunc("POST /oid4vci/v1/par", h.par)
	mux.HandleFunc("GET /oid4vci/v1/authorize", h.authorize)
	mux.HandleFunc("POST /oid4vci/v1/token", h.token)
	// The identification page of the authorization flow: a browser page,
	// rendered on the server, so it sits at /identify/ rather than under
	// the /oid4vci/v1 prefix the wallet-facing OAuth2 endpoints use. Its
	// form posts back to the same origin.
	mux.HandleFunc("GET /identify/", h.sameBrowser(h.identifyPage))
	mux.HandleFunc("POST /identify/complete", h.sameBrowser(h.identifyComplete))
	mux.HandleFunc("POST /identify/accept", h.sameBrowser(h.offerAccept))
	mux.HandleFunc("POST /identify/reject", h.sameBrowser(h.identifyReject))
	mux.HandleFunc("POST /identify/pid", h.sameBrowser(h.identifyPID))
	mux.HandleFunc("GET /wallets", h.acceptedWallets)
	mux.HandleFunc("GET "+disclosure.PathPrefix+"{name}", h.disclosurePolicy)
	mux.HandleFunc("GET "+pidCallbackPath, h.identifyPIDCallback)
	mux.Handle("GET /static/", web.Static.Handler())
}

func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	health.Handler("", map[string]health.Check{"cache:fresh": func(context.Context) error {
		if h.cache.Stale() {
			return health.ErrWarn
		}
		return nil
	}})(w, r)
}

// statusMargin is what the status of a wallet has to outlive a credential.
const statusMargin = 24 * time.Hour

// credentialConfigurations builds credential_configurations_supported
// from the attestation-registry cache, for the issuable schemes only, with what
// this issuer asks of the wallet: attested keys, and one presentation per
// credential. statusPeriod is how long the wallet provider has to keep the
// status of the wallet, for the revocable credential that lasts most.
func (h *Handler) credentialConfigurations() (configs map[string]any, statusPeriod time.Duration) {
	configs = make(map[string]any)
	for id, cfg := range h.catalogue.Configurations() {
		var period time.Duration
		if def, _, ok := h.catalogue.Resolve(id); ok && def.Rulebook.Revocable() {
			period = claimset.Validity(def) + statusMargin
		}
		statusPeriod = max(statusPeriod, period)
		if levels := h.issuance.KeyLevels(); levels != nil {
			cfg.RequireKeyAttestation(levels, period)
		}
		cfg.CredentialMetadata.DisclosurePolicy = h.policies[credentialconfig.SchemeID(id)]
		cfg.UseOnce(issuance.BatchSize, issuance.ReissueTrigger)
		configs[id] = cfg
	}
	return configs, statusPeriod
}

// credentialIssuerMetadata serves the metadata as JSON, or signed with the
// access certificate when the wallet asks for application/jwt (OID4VCI 1.0
// §12.2.2). Without an access certificate it is always JSON.
func (h *Handler) credentialIssuerMetadata(w http.ResponseWriter, r *http.Request) {
	configs, statusPeriod := h.credentialConfigurations()
	metadata := oid4vci.BuildCredentialIssuerMetadata(h.baseURL, configs, h.issuance.RequestKey(), issuance.BatchSize)
	metadata.PreferredClientStatusPeriod = int64(statusPeriod.Seconds())
	metadata.RevocationEndpoint = h.baseURL + ownRevocationPath
	metadata.IssuerInfo = oid4vci.InfoOf(h.registrations(r.Context()))
	w.Header().Set("Vary", "Accept")
	if h.access == nil || !wantsJWT(r) {
		writeJSON(w, http.StatusOK, metadata)
		return
	}
	signed, err := metadata.Sign(h.access, time.Now())
	if err != nil {
		slog.ErrorContext(r.Context(), "issuer metadata not signed", "error.type", "metadata.signature", "error.message", err.Error())
		http.Error(w, "The metadata cannot be signed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/jwt")
	_, _ = w.Write([]byte(signed))
}

// wantsJWT says whether the first type of Accept that this service has is
// application/jwt.
func wantsJWT(r *http.Request) bool {
	for _, part := range strings.Split(r.Header.Get("Accept"), ",") {
		mediaType, params, err := mime.ParseMediaType(part)
		if err != nil || params["q"] == "0" {
			continue
		}
		switch mediaType {
		case "application/jwt":
			return true
		case "application/json", "application/*", "*/*":
			return false
		}
	}
	return false
}

// registrations returns the registration certificates of this issuer that the
// registrar gives now. One that is missing does not stop the issuer: the wallet
// says to the person what it cannot check.
func (h *Handler) registrations(ctx context.Context) []registration.Certificate {
	var out []registration.Certificate
	for _, source := range h.registered {
		cert, err := source.Get(ctx)
		if err != nil {
			slog.WarnContext(ctx, "no registration certificate", "error.type", "registration.unavailable", "error.message", err.Error())
			continue
		}
		out = append(out, cert)
	}
	return out
}

// Identify gives this issuer its access certificate and the registration
// certificates of its services. Call it before Routes.
func (h *Handler) Identify(access *accesscert.Key, registered ...*registration.Source) {
	h.access, h.registered = access, registered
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
