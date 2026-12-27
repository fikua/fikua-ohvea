package httpapi

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"github.com/fikua/fikua-ohvea/internal/platform/operatorauth"
	"github.com/fikua/fikua-ohvea/internal/statuslist"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/audit"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/issuance"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

func (h *Handler) jwks(w http.ResponseWriter, r *http.Request) {
	keys := []*fikuacrypto.SigningKey{h.issuerKey}
	if h.issuance != nil {
		keys = h.issuance.SigningKeys()
	}
	body, err := fikuacrypto.KeySetJSON(keys...)
	if err != nil {
		writeOAuthError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Failed to build JWK Set: "+err.Error()))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (h *Handler) listIssuanceRecords(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := parseIntParam(q.Get("page"), 1)
	size := parseIntParam(q.Get("size"), 20)
	sort := q.Get("sort")
	if sort == "" {
		sort = "created_at"
	}
	order := q.Get("order")
	if order == "" {
		order = "desc"
	}
	writeJSON(w, http.StatusOK, h.issuance.ListIssuanceRecords(page, size, sort, order))
}

// operatorID is the operator the guard let through; empty when none did.
func operatorID(r *http.Request) string {
	op, _ := operatorauth.FromContext(r.Context())
	return op.Subject
}

func parseIntParam(v string, fallback int) int {
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return fallback
	}
	return n
}

func (h *Handler) triggerIssuance(w http.ResponseWriter, r *http.Request) {
	var req issuance.TriggerIssuanceRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeOAuthError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid request body: "+err.Error()))
		return
	}
	result, err := h.issuance.TriggerIssuance(r.Context(), req)
	count(r.Context(), opOfferCreate, err)
	if err != nil {
		writeOAuthError(w, err)
		return
	}
	audit.IssuanceCreated(r.Context(), result.IssuanceID, req.CredentialType, operatorID(r))
	writeJSON(w, http.StatusOK, result)
}

// statusList serves the signed Status List Token JWT (IETF Token Status
// List, draft-ietf-oauth-status-list-21 §8) for the {listID} path param —
// only "pid" exists today. The credentials in mdoc need it as a CWT: a client
// that accepts only that one gets it.
func (h *Handler) statusList(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Vary", "Accept")
	if accept := r.Header.Get("Accept"); strings.Contains(accept, statuslist.MediaTypeCWT) && !strings.Contains(accept, statuslist.MediaTypeJWT) {
		list, err := h.issuance.GetStatusListCWT(r.PathValue("listID"))
		if err != nil {
			writeOAuthError(w, err)
			return
		}
		w.Header().Set("Content-Type", statuslist.MediaTypeCWT)
		w.Header().Set("Cache-Control", "max-age=60")
		_, _ = w.Write(list)
		return
	}
	token, err := h.issuance.GetStatusListToken(r.PathValue("listID"))
	if err != nil {
		writeOAuthError(w, err)
		return
	}
	w.Header().Set("Content-Type", statuslist.MediaTypeJWT)
	w.Header().Set("Cache-Control", "max-age=60")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(token))
}

// revokeIssuance marks an issued credential's status list entry INVALID.
func (h *Handler) revokeIssuance(w http.ResponseWriter, r *http.Request) {
	err := h.issuance.RevokeCredential(r.PathValue("id"))
	count(r.Context(), opCredentialRevoke, err)
	if err != nil {
		writeOAuthError(w, err)
		return
	}
	audit.CredentialRevoked(r.Context(), r.PathValue("id"), operatorID(r))
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) nonce(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	accessToken := extractAccessToken(r.Header.Get("Authorization"))
	dpopHeader, err := oauth2.SingleDPoPHeader(r.Header.Values("DPoP"))
	if err != nil {
		writeOAuthError(w, err)
		return
	}
	nonce, err := h.issuance.GenerateNonce(r.Context(), accessToken, dpopHeader)
	if err != nil {
		writeOAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"c_nonce": nonce})
}

// maxCredentialRequest is much more than a request with one proof and its
// certificates.
const maxCredentialRequest = 256 << 10

func (h *Handler) credential(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	reject := func(err error) {
		count(r.Context(), opCredentialIssue, err)
		audit.CredentialRejected(r.Context(), oauthErrorCode(err))
		writeOAuthError(w, err)
	}
	authHeader := r.Header.Get("Authorization")
	accessToken := extractAccessToken(authHeader)
	if accessToken == "" {
		reject(oauth2.Unauthorized(oauth2.InvalidToken, "Missing access token"))
		return
	}
	// This issuer is HAIP-only: every access token is DPoP-bound, so
	// presenting it with the Bearer scheme is rejected outright, before
	// any DPoP proof validation — matching the Java issuer's ordering.
	if hasCaseInsensitivePrefix(authHeader, "bearer ") {
		reject(oauth2.Unauthorized(oauth2.InvalidToken, "DPoP-bound tokens must use DPoP authorization scheme, not Bearer"))
		return
	}
	dpopHeader, err := oauth2.SingleDPoPHeader(r.Header.Values("DPoP"))
	if err != nil {
		reject(err)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCredentialRequest))
	if err != nil {
		reject(oauth2.BadRequest(oauth2.InvalidCredentialRequest, "Failed to read request body: "+err.Error()))
		return
	}
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	resp, respType, issueErr := h.issuance.Credential(r.Context(), accessToken, dpopHeader, mediaType, body)
	if issueErr != nil {
		reject(issueErr)
		return
	}
	count(r.Context(), opCredentialIssue, nil)
	w.Header().Set("Content-Type", respType)
	_, _ = w.Write(resp)
}

// extractAccessToken strips a case-insensitive "Bearer " or "DPoP " prefix
// from an Authorization header, matching the Java issuer's
// IssuerController.extractAccessToken.
func extractAccessToken(authHeader string) string {
	for _, prefix := range []string{"Bearer ", "DPoP "} {
		if hasCaseInsensitivePrefix(authHeader, prefix) {
			return authHeader[len(prefix):]
		}
	}
	return ""
}

func hasCaseInsensitivePrefix(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := 0; i < len(prefix); i++ {
		a, b := s[i], prefix[i]
		if 'A' <= a && a <= 'Z' {
			a += 'a' - 'A'
		}
		if 'A' <= b && b <= 'Z' {
			b += 'a' - 'A'
		}
		if a != b {
			return false
		}
	}
	return true
}

// oauthErrorCode is the stable OAuth2 error code of err, for the audit event
// and the business counter; never its description.
func oauthErrorCode(err error) string {
	if exc, ok := err.(*oauth2.Exception); ok {
		return string(exc.Err.Code)
	}
	return "server_error"
}

func writeOAuthError(w http.ResponseWriter, err error) {
	exc, ok := err.(*oauth2.Exception)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, oauth2.Error{Code: oauth2.InvalidRequest, Description: err.Error()})
		return
	}
	if exc.HTTPStatus == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "10")
	}
	writeJSON(w, exc.HTTPStatus, exc.Err)
}

// issuanceFields implements GET /oid4vci/v1/issuance/fields?credential_type=:
// the fields a person fills in to issue that credential (the issuer adds
// its own claims). The issuer portal draws its form from it.
func (h *Handler) issuanceFields(w http.ResponseWriter, r *http.Request) {
	credentialType := r.URL.Query().Get("credential_type")
	def, _, ok := h.catalogue.Resolve(credentialType)
	if !ok {
		writeOAuthError(w, oauth2.BadRequest(oauth2.InvalidRequest, "This issuer does not issue credential_type "+strconv.Quote(credentialType)))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"credential_type": credentialType, "fields": claimset.SubjectFields(def)})
}
