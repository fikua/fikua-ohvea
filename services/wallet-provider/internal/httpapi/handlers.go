// Package httpapi exposes this service's endpoints: WIA issuance and its
// (mock) status check.
package httpapi

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"

	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/audit"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/health"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/walletprovider"
)

// opAttestationIssue is the business operation of the wallet provider
// (OBS-09): it issues a Wallet Instance Attestation.
const opAttestationIssue = "wallet_attestation.issue"

// operations is ohvea.business.operations for the wallet provider.
var operations = telemetry.NewOperations()

// Handler serves the Wallet Provider's JSON API.
type Handler struct {
	walletProvider *walletprovider.Service
}

// NewHandler builds an httpapi Handler.
func NewHandler(walletProvider *walletprovider.Service) *Handler {
	return &Handler{walletProvider: walletProvider}
}

// Routes registers this handler's endpoints on mux. Paths match the Java
// service's ("/wallet-provider/issue-wia",
// "/wallet-provider/attestation/status") so fikua-lab-wallet needs no
// client-side change beyond its base URL.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /health", h.health)
	mux.HandleFunc("POST /wallet-provider/issue-wia", h.issueWIA)
	mux.HandleFunc("GET /wallet-provider/attestation/status", h.attestationStatus)
}

func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	health.Handler("", nil)(w, r)
}

func (h *Handler) issueWIA(w http.ResponseWriter, r *http.Request) {
	var req walletprovider.IssueWIARequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		operations.Count(r.Context(), opAttestationIssue, telemetry.OutcomeRejected, "invalid_json")
		audit.Rejected(r.Context(), "invalid_json")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid_json"})
		return
	}

	result, err := h.walletProvider.IssueWIA(req)
	var reqErr *walletprovider.RequestError
	switch {
	case errors.As(err, &reqErr):
		operations.Count(r.Context(), opAttestationIssue, telemetry.OutcomeRejected, reqErr.Code)
		audit.Rejected(r.Context(), reqErr.Code)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": reqErr.Code})
		return
	case err != nil:
		operations.Count(r.Context(), opAttestationIssue, telemetry.OutcomeError, "signing_failed")
		slog.ErrorContext(r.Context(), "wallet attestation not signed", telemetry.ErrorAttrs("signing_failed", err)...)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "signing_failed"})
		return
	}
	operations.Count(r.Context(), opAttestationIssue, telemetry.OutcomeSuccess, "")
	audit.WIAIssued(r.Context(), result.KeyThumbprint)
	writeJSON(w, http.StatusOK, result)
}

func (h *Handler) attestationStatus(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing id"})
		return
	}
	writeJSON(w, http.StatusOK, h.walletProvider.Status(id))
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
