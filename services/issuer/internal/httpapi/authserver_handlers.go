package httpapi

import (
	"net/http"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/audit"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/authserver"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/web"
)

// authorizeErrorTemplate renders the HTML error page of the browser-facing
// steps (/authorize and the identification page). The other OAuth2
// endpoints are called machine-to-machine and answer JSON.
var authorizeErrorTemplate = web.Page("authorize_error.html")

func (h *Handler) authServerMetadata(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, buildHAIPAuthServerMetadata(h.baseURL))
}

// authServerJWKS serves the JWK Set of the AS's access-token key. The
// issuer verifies its own tokens in-process, but RFC 8414 requires
// jwks_uri and external resource servers may use it. Not the same set as
// /oid4vci/v1/jwks, which holds the credential-signing key.
func (h *Handler) authServerJWKS(w http.ResponseWriter, r *http.Request) {
	body, err := h.authServerKey.JWKSetJSON()
	if err != nil {
		writeOAuthError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Failed to build JWK Set: "+err.Error()))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "max-age=600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (h *Handler) par(w http.ResponseWriter, r *http.Request) {
	form, err := parseForm(r)
	if err != nil {
		writeOAuthError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid form body: "+err.Error()))
		return
	}
	wiaHeader, popHeader := clientAttestationHeaders(r)
	dpopHeader, err := oauth2.SingleDPoPHeader(r.Header.Values("DPoP"))
	if err != nil {
		writeOAuthError(w, err)
		return
	}

	requestURI, expiresIn, err := h.authServer.HandlePar(r.Context(), form, wiaHeader, popHeader, dpopHeader)
	if err != nil {
		writeOAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"request_uri": requestURI, "expires_in": expiresIn})
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request) {
	var identifiedCookie string
	if c, err := r.Cookie(authserver.IdentifiedCookieName); err == nil {
		identifiedCookie = c.Value
	}
	result, err := h.authServer.HandleAuthorize(r.Context(), r.URL.Query().Get("request_uri"), r.URL.Query().Get("client_id"), identifiedCookie)
	if err != nil {
		writeAuthorizeError(w, err)
		return
	}
	if result.IdentifyRedirect != "" {
		h.authServer.BindBrowser(result.Session, browserSecret(w, r))
		http.Redirect(w, r, result.IdentifyRedirect, http.StatusFound)
		return
	}
	redirect, err := authserver.BuildAuthorizationRedirect(result, h.baseURL)
	if err != nil {
		writeAuthorizeError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid redirect_uri: "+err.Error()))
		return
	}
	http.Redirect(w, r, redirect, http.StatusFound)
}

func (h *Handler) token(w http.ResponseWriter, r *http.Request) {
	form, err := parseForm(r)
	if err != nil {
		writeOAuthError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid form body: "+err.Error()))
		return
	}
	req := oauth2.TokenRequestFromForm(form)
	// RFC 6749 §2.3.1: client_secret_basic sends client_id (and a
	// secret this AS doesn't use for authentication) via HTTP Basic
	// auth on the Authorization header, not as a form parameter — a
	// client authenticating this way had its client_id silently missed
	// entirely, since only the form was ever consulted.
	if basicClientID, _, ok := r.BasicAuth(); ok && req.ClientID == "" {
		req.ClientID = basicClientID
	}
	w.Header().Set("Cache-Control", "no-store")
	handle := h.authServer.HandleAuthCodeToken
	switch req.GrantType {
	case oauth2.AuthorizationCodeGrantType:
	case oauth2.RefreshTokenGrantType:
		handle = h.authServer.HandleRefreshToken
	default:
		audit.TokenRejected(r.Context(), string(oauth2.UnsupportedGrantType))
		writeOAuthError(w, oauth2.BadRequest(oauth2.UnsupportedGrantType, "Only the authorization_code and refresh_token grants are supported"))
		return
	}

	dpopHeader, err := oauth2.SingleDPoPHeader(r.Header.Values("DPoP"))
	if err != nil {
		audit.TokenRejected(r.Context(), oauthErrorCode(err))
		writeOAuthError(w, err)
		return
	}
	wiaHeader, popHeader := clientAttestationHeaders(r)

	resp, err := handle(r.Context(), req, dpopHeader, wiaHeader, popHeader)
	count(r.Context(), opTokenIssue, err)
	if err != nil {
		audit.TokenRejected(r.Context(), oauthErrorCode(err))
		writeOAuthError(w, err)
		return
	}
	audit.TokenIssued(r.Context(), req.ClientID)
	writeJSON(w, http.StatusOK, resp)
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

// clientAttestationHeaders extracts the ATCA draft-07 WIA/PoP headers,
// shared by /par and /token — the only two endpoints that accept
// header-based client attestation.
func clientAttestationHeaders(r *http.Request) (wia, pop string) {
	return r.Header.Get(oauth2.HeaderClientAttestation), r.Header.Get(oauth2.HeaderClientAttestationPoP)
}

// writeAuthorizeError renders authorizeErrorTemplate instead of JSON —
// GET /oid4vci/v1/authorize is loaded directly in a browser (redirected
// there by a wallet), so a failure here should read as a page, not a raw
// JSON error body.
func writeAuthorizeError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	oauthErr := oauth2.Error{Code: oauth2.InvalidRequest, Description: err.Error()}
	if exc, ok := err.(*oauth2.Exception); ok {
		status = exc.HTTPStatus
		oauthErr = exc.Err
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_ = authorizeErrorTemplate.Execute(w, oauthErr)
}
