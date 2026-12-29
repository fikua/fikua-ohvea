// Package httpapi exposes the wallet provider: the account of a wallet unit,
// its attestations, keys and signatures, its revocation, and the status lists.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/audit"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/walletprovider"
)

const (
	base    = "/wallet-provider/"
	maxBody = 1 << 20
)

// operations is ohvea.business.operations for the wallet provider (OBS-09).
var operations = telemetry.NewOperations()

// Handler serves the wallet provider's API.
type Handler struct {
	service *walletprovider.Service
	guard   func(http.HandlerFunc) http.HandlerFunc
	checks  map[string]health.Check
}

// NewHandler returns a Handler. guard protects the routes of the operators.
func NewHandler(service *walletprovider.Service, guard func(http.HandlerFunc) http.HandlerFunc, checks map[string]health.Check) *Handler {
	return &Handler{service: service, guard: guard, checks: checks}
}

// Routes registers the endpoints on mux.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /health", health.Handler("", h.checks))
	handle(mux, "account/begin", "wallet_unit.activate", func(r *http.Request, _ struct{}) (any, error) {
		return h.service.BeginAccount(network(r))
	})
	handle(mux, "account/finish", "wallet_unit.activate", func(r *http.Request, a answer) (any, error) {
		account, err := h.service.FinishAccount(r.Context(), network(r), a.ID, a.Credential)
		if err == nil {
			audit.UnitActivated(r.Context(), account.UnitID)
		}
		return account, err
	})
	handle(mux, "login/begin", "wallet_unit.login", func(*http.Request, struct{}) (any, error) { return h.service.BeginLogin() })
	handle(mux, "login/finish", "wallet_unit.login", func(r *http.Request, a struct {
		answer
		UnitID string `json:"unit_id"`
	}) (any, error) {
		return h.service.FinishLogin(r.Context(), a.ID, a.Credential, a.UnitID)
	})
	handle(mux, "logout", "wallet_unit.logout", func(r *http.Request, _ struct{}) (any, error) {
		h.service.Close(bearer(r))
		return struct{}{}, nil
	})
	handle(mux, "issue-wia", "wallet_attestation.issue", func(r *http.Request, req walletprovider.WIARequest) (any, error) {
		wia, err := h.service.IssueWIA(r.Context(), bearer(r), req)
		if err == nil {
			audit.WIAIssued(r.Context(), wia.KeyThumbprint)
		}
		return wia, err
	})
	handle(mux, "keys", "key_attestation.issue", func(r *http.Request, req walletprovider.KeysRequest) (any, error) {
		keys, err := h.service.CreateKeys(r.Context(), bearer(r), req)
		if err == nil {
			audit.KAIssued(r.Context(), len(keys.Keys))
		}
		return keys, err
	})
	handle(mux, "keys/delete", "wscd.delete", func(r *http.Request, req struct {
		IDs []string `json:"ids"`
	}) (any, error) {
		return struct{}{}, h.service.DeleteKeys(r.Context(), bearer(r), req.IDs)
	})
	handle(mux, "sign/begin", "wscd.sign", func(r *http.Request, req struct {
		Items []walletprovider.SignItem `json:"items"`
	}) (any, error) {
		return h.service.BeginSign(r.Context(), bearer(r), req.Items)
	})
	handle(mux, "sign/finish", "wscd.sign", func(r *http.Request, a answer) (any, error) {
		signatures, err := h.service.FinishSign(r.Context(), bearer(r), a.ID, a.Credential)
		return map[string]any{"signatures": signatures}, err
	})
	handle(mux, "revoke", "wallet_unit.revoke", func(r *http.Request, req struct {
		Code   string `json:"code"`
		UnitID string `json:"unit_id"`
	}) (any, error) {
		var unit string
		var err error
		if req.Code != "" {
			unit, err = h.service.RevokeWithCode(r.Context(), req.Code)
		} else {
			unit, err = h.service.RevokeOwn(r.Context(), bearer(r), req.UnitID)
		}
		return h.revoked(r.Context(), unit, walletprovider.ReasonUser, err)
	})
	mux.HandleFunc("GET "+base+"units", h.guard(func(w http.ResponseWriter, r *http.Request) {
		units, err := h.service.Units(r.Context())
		reply(w, r, "wallet_unit.list", units, err)
	}))
	mux.HandleFunc("POST "+base+"units/{id}/revoke", h.guard(func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		out, err := h.revoked(r.Context(), id, walletprovider.ReasonOperator, h.service.Revoke(r.Context(), id, walletprovider.ReasonOperator))
		reply(w, r, "wallet_unit.revoke", out, err)
	}))
	mux.HandleFunc("GET "+base+"status-lists/{list}", h.statusList)
	mux.HandleFunc("GET "+base+"certification", certification)
}

func (h *Handler) revoked(ctx context.Context, unit, reason string, err error) (any, error) {
	if err == nil {
		audit.UnitRevoked(ctx, unit, reason)
	}
	return map[string]string{"status": "revoked"}, err
}

// answer is what the browser gives back after a ceremony.
type answer struct {
	ID         string          `json:"id"`
	Credential json.RawMessage `json:"credential"`
}

// handle serves POST base+path with a JSON body.
func handle[Req any](mux *http.ServeMux, path, operation string, do func(*http.Request, Req) (any, error)) {
	mux.HandleFunc("POST "+base+path, func(w http.ResponseWriter, r *http.Request) {
		var req Req
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
		if err == nil && len(body) > 0 {
			err = json.Unmarshal(body, &req)
		}
		if err != nil {
			reply(w, r, operation, nil, &walletprovider.RequestError{Code: "invalid_json", Err: err})
			return
		}
		out, err := do(r, req)
		reply(w, r, operation, out, err)
	})
}

func bearer(r *http.Request) string {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return token
}

// network is who calls, to limit its wallets: an IPv4 address, or the /48 of an
// IPv6 one, which is the most that one customer gets. Cloudflare writes the
// header and replaces that of the client: nobody can choose it from the
// internet, only another container of the platform. Without the header,
// everybody behind the proxy is one network.
func network(r *http.Request) string {
	raw := r.Header.Get("Cf-Connecting-Ip")
	if raw == "" {
		raw, _, _ = net.SplitHostPort(r.RemoteAddr)
	}
	address, err := netip.ParseAddr(raw)
	if err != nil {
		return ""
	}
	if address = address.Unmap().WithZone(""); address.Is4() {
		return address.String()
	}
	prefix, _ := address.Prefix(48) // an IPv6 address always has it
	return prefix.String()
}

func classify(err error) (string, bool) {
	var refused *walletprovider.RequestError
	if errors.As(err, &refused) {
		return refused.Code, true
	}
	return "internal", false
}

func reply(w http.ResponseWriter, r *http.Request, operation string, out any, err error) {
	operations.Record(r.Context(), operation, err, classify)
	var refused *walletprovider.RequestError
	switch {
	case errors.As(err, &refused):
		audit.Rejected(r.Context(), refused.Code)
		status := http.StatusBadRequest
		switch refused.Code {
		case "login_required", "passkey_not_valid", "account_unknown":
			status = http.StatusUnauthorized
		case "wallet_revoked", "wallet_version_refused", "another_wallet":
			status = http.StatusForbidden
		case "too_many_wallets":
			status = http.StatusTooManyRequests
		case "unit_unknown", "list_unknown":
			status = http.StatusNotFound
		}
		body := map[string]string{"error": refused.Code}
		if refused.Reason != "" {
			body["reason"] = refused.Reason
		}
		writeJSON(w, status, body)
	case err != nil:
		slog.ErrorContext(r.Context(), "wallet provider operation failed", append(telemetry.ErrorAttrs("internal", err), "operation", operation)...)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal"})
	default:
		writeJSON(w, http.StatusOK, out)
	}
}

func (h *Handler) statusList(w http.ResponseWriter, r *http.Request) {
	token, err := h.service.StatusList(r.Context(), r.PathValue("list"))
	if err != nil {
		reply(w, r, "status_list.read", nil, err)
		return
	}
	w.Header().Set("Content-Type", "application/statuslist+jwt")
	w.Header().Set("Cache-Control", "public, max-age=300")
	_, _ = io.WriteString(w, token)
}

// certification says the truth: nothing here is certified.
func certification(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"wallet_solution": map[string]any{"certified": false, "note": "Fikua Ohvea is a test environment. No conformity assessment body has certified this wallet solution."},
		"key_storage":     map[string]any{"certified": false, "is_wscd": false, "type": "remote, software", "note": "The keys are in a SoftHSM2 token, which is software. This is not a certified WSCD."},
	})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
