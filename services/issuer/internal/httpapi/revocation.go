package httpapi

import (
	"context"
	"net/http"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/audit"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

// ownRevocationPath is where a wallet unit revokes what it got here.
const ownRevocationPath = "/oid4vci/v1/credential/revoke"

// Grants finds the record of a refresh token (issuance.AuthServerRecords).
type Grants interface {
	RecordOf(ctx context.Context, token, holder string) (recordID string, ok bool, err error)
}

// AllowOwnRevocation opens the route for a person to revoke their credentials.
// Call it before Routes.
func (h *Handler) AllowOwnRevocation(grants Grants) { h.grants = grants }

// revokeOwn revokes every credential of a refresh token, at the request of the
// person (ARF 3.0 VCR_07a). The wallet shows that it is the one that got them:
// the refresh token, its attestation and its DPoP key. It works for as long as
// the credentials do, also when they cannot be issued again.
func (h *Handler) revokeOwn(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	recordID, err := h.ownRecord(r)
	if err == nil {
		err = h.issuance.RevokeCredential(recordID)
	}
	count(r.Context(), opCredentialRevoke, err)
	if err != nil {
		writeOAuthError(w, err)
		return
	}
	audit.CredentialRevokedByPerson(r.Context(), recordID)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) ownRecord(r *http.Request) (string, error) {
	if h.grants == nil {
		return "", oauth2.BadRequest(oauth2.InvalidRequest, "This issuer has no credentials to revoke")
	}
	form, err := parseForm(r)
	if err != nil {
		return "", oauth2.BadRequest(oauth2.InvalidRequest, "Invalid form body: "+err.Error())
	}
	dpop, err := oauth2.SingleDPoPHeader(r.Header.Values("DPoP"))
	if err != nil {
		return "", err
	}
	wia, pop := clientAttestationHeaders(r)
	req := oauth2.TokenRequestFromForm(form)
	holder, err := h.authServer.Holder(r.Context(), req, ownRevocationPath, dpop, wia, pop)
	if err != nil {
		return "", err
	}
	recordID, ok, err := h.grants.RecordOf(r.Context(), req.RefreshToken, holder)
	if err != nil {
		return "", oauth2.ServiceUnavailable(oauth2.ServerError, "Issuance records unavailable")
	}
	if !ok {
		return "", oauth2.BadRequest(oauth2.InvalidGrant, "Invalid refresh token")
	}
	return recordID, nil
}
