package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
)

// credentialRequest is one entry of createSessionRequest.Credentials.
type credentialRequest struct {
	ID             string   `json:"id"`
	CredentialType string   `json:"credential_type"`
	Claims         []string `json:"claims"`
	Format         string   `json:"format"`
	Namespace      string   `json:"namespace"` // of an mdoc, when it is not the one of its type
	// TrustedAuthorities limits the issuers (OID4VP §6.1.1, type aki).
	TrustedAuthorities []session.DCQLTrustedAuthority `json:"trusted_authorities"`
}

// createSessionRequest is POST /oid4vp/v1/session's body — what the
// verification frontend asks for. Two shapes are accepted: Credentials, a
// list for a multi-credential session (e.g. a PID plus a bound
// attestation), or the flat CredentialType/Claims/Format fields for a
// single-credential session — kept for existing callers, and simply
// wrapped into a one-element Credentials list of its own. When neither is
// given, the PID request this ecosystem exists to make by default applies.
type createSessionRequest struct {
	// IntendedUse is the use of the register that the data is for. Without
	// any other field, everything of that use is asked for.
	IntendedUse    string              `json:"intended_use"`
	Credentials    []credentialRequest `json:"credentials"`
	SamePerson     []string            `json:"same_person"` // claims equal in every credential
	CredentialType string              `json:"credential_type"`
	Claims         []string            `json:"claims"`
	Format         string              `json:"format"`
	Namespace      string              `json:"namespace"`
	RedirectURI    string              `json:"redirect_uri"` // same device: where the person comes back

	TrustedAuthorities []session.DCQLTrustedAuthority `json:"trusted_authorities"`
}

// The PID is the default of a session request that names nothing. Its type and
// the name of the date of birth depend on the format (PID Rulebook: SD-JWT VC
// and mdoc have their own names).
func (c *credentialRequest) defaultToPID() {
	credentialType, birthDate := "urn:eudi:pid:1", "birthdate"
	if verifier.IsMdocFormat(c.Format) {
		credentialType, birthDate = "eu.europa.ec.eudi.pid.1", "birth_date"
	}
	if c.CredentialType == "" {
		c.CredentialType = credentialType
	}
	if len(c.Claims) == 0 {
		c.Claims = []string{"given_name", "family_name", birthDate}
	}
}

// defaultCredentialID is the DCQL credential-query ID used for a
// single-credential session — matches the fixed ID this Verifier always
// used before it could request more than one credential, so an existing
// caller's vp_token handling (keyed by this ID, or sent as a bare string)
// keeps working unchanged.
const defaultCredentialID = "requested_credential"

// oid4vpCreateSession implements POST /oid4vp/v1/session: builds a
// verification session and returns the request_uri a wallet is pointed at,
// usually via a QR code the frontend renders from it.
func (h *Handler) oid4vpCreateSession(w http.ResponseWriter, r *http.Request) {
	var req createSessionRequest
	// A body is optional here. One that cannot be read is refused: the
	// defaults would ask for something else than the client wanted.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeOAuthError(w, oauth2.BadRequest(oauth2.InvalidRequest, "The body is not a valid session request"))
		return
	}

	if err := h.allowed(r, req.IntendedUse); err != nil {
		if exc := (*oauth2.Exception)(nil); errors.As(err, &exc) && exc.HTTPStatus == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Basic realm="verifier"`)
		}
		writeOAuthError(w, err)
		return
	}

	credentials := req.Credentials
	if len(credentials) > 0 && len(req.TrustedAuthorities) > 0 {
		writeOAuthError(w, oauth2.BadRequest(oauth2.InvalidRequest, "trusted_authorities goes in each one of the credentials"))
		return
	}
	wholeUse := req.IntendedUse != "" && len(credentials) == 0 && req.CredentialType == "" && len(req.Claims) == 0
	if len(credentials) == 0 && !wholeUse {
		flat := credentialRequest{
			ID:             defaultCredentialID,
			CredentialType: req.CredentialType,
			Claims:         req.Claims,
			Format:         req.Format,
			Namespace:      req.Namespace,

			TrustedAuthorities: req.TrustedAuthorities,
		}
		flat.defaultToPID()
		credentials = []credentialRequest{flat}
	}

	verifierCredentials := make([]verifier.CredentialRequest, 0, len(credentials))
	for _, c := range credentials {
		verifierCredentials = append(verifierCredentials, verifier.CredentialRequest{
			ID:             c.ID,
			CredentialType: c.CredentialType,
			Claims:         c.Claims,
			Format:         c.Format,
			Namespace:      c.Namespace,

			TrustedAuthorities: c.TrustedAuthorities,
		})
	}

	result, err := h.verifier.CreateSession(r.Context(), verifier.CreateSessionRequest{
		IntendedUse: req.IntendedUse,
		Credentials: verifierCredentials,
		SamePerson:  req.SamePerson,
		RedirectURI: req.RedirectURI,
	})
	// A wrong request is a 400. The rest is the verifier's own failure
	// (building or signing the request object): 500.
	countErr(r.Context(), opSessionCreate, err)
	if err != nil {
		writeOAuthError(w, fmt.Errorf("failed to create verification session: %w", err))
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"session_id":  result.SessionID,
		"request_uri": result.RequestURI,
		"client_id":   result.ClientID,
		"state":       result.State,
		// The secret to read the claims at GET /result/{id}, sent as
		// "Authorization: Bearer <result_token>". The QR code never has it.
		"result_token": result.ResultToken,
	})
}

// oid4vpRequestObject implements GET|POST /oid4vp/v1/request/{id}: serves
// the signed Authorization Request the wallet fetches.
//
// POST is registered alongside GET for OID4VP's request_uri_method=post,
// where a wallet may send wallet_metadata/wallet_nonce form parameters.
// wallet_nonce comes back in the signed request. wallet_metadata is ignored:
// this Verifier is HAIP-fixed, so there is nothing it would negotiate.
//
// The response media type is application/oauth-authz-req+jwt, per RFC 9101
// §10.8 and OID4VP §5.10. It had been application/json in the Java
// controller (with a standing TODO at the line), which a wallet that
// content-negotiates rejects outright — the request object is a JWS
// compact string, not a JSON document, whatever it happens to contain.
func (h *Handler) oid4vpRequestObject(w http.ResponseWriter, r *http.Request) {
	walletNonce := ""
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		form, err := parseForm(r)
		if err != nil {
			writeOAuthError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid form body"))
			return
		}
		walletNonce = form["wallet_nonce"]
	}
	requestObject, err := h.verifier.GetRequestObject(r.PathValue("id"), walletNonce)
	if err != nil {
		writeOAuthError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/"+verifier.JARType)
	// The Request Object is bound to one session and carries a nonce; a
	// cached copy is a replayed one.
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(requestObject))
}

// oid4vpResponse implements POST /oid4vp/v1/response: receives the wallet's
// VP Token (direct_post) or the JWE carrying it (direct_post.jwt), verifies
// it, and answers with the redirect_uri OID4VP §8.2 defines for the
// same-device flow.
//
// A rejected presentation is a 400 with the error body, never a 200 — §8.2
// requires the Verifier refuse rather than acknowledge, and a wallet that
// got a 200 would tell the holder their credential had been accepted.
func (h *Handler) oid4vpResponse(w http.ResponseWriter, r *http.Request) {
	form, err := parseForm(r)
	if err != nil {
		writeOAuthError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid form body: "+err.Error()))
		return
	}

	result, sess, err := h.verifier.HandleResponse(r.Context(), verifier.ResponseRequest{
		VPToken:  form["vp_token"],
		State:    form["state"],
		Response: form["response"],
	})
	if err != nil {
		countErr(r.Context(), opPresentationVerify, err)
		writeOAuthError(w, err)
		return
	}
	countResult(r.Context(), result)
	if result.Status != verifier.StatusSuccess {
		writeJSON(w, http.StatusBadRequest, result)
		return
	}
	writeJSON(w, http.StatusOK, responseBody(sess, h.verifier.ResultURI))
}

// responseBody is the answer to a wallet's accepted presentation: the
// page where the person comes back (same device, with the response code), the
// result, or nothing for an internal session. A bridge login by QR code continues on the page that showed the QR
// code (it reloads itself), maybe on another device: the wallet is sent
// nowhere and shows that the presentation is done.
func responseBody(v session.VerificationSession, resultURI func(string) string) map[string]string {
	if v.RedirectURI != "" {
		return map[string]string{"redirect_uri": verifier.ReturnURI(v)}
	}
	if v.Internal {
		return map[string]string{}
	}
	return map[string]string{"redirect_uri": resultURI(v.SessionID)}
}

// oid4vpResult implements GET /oid4vp/v1/result/{id}: the frontend's poll
// for a session's outcome. A live but unpresented session answers 200 with
// a "pending" error status rather than 404 — the frontend is asking "is it
// done yet", and 404 is reserved for a session id that is genuinely gone.
// The claims come only with the session's result token as a Bearer token. A
// session with a redirect_uri is pending until its creator sends the
// response_code that came back with the person.
func (h *Handler) oid4vpResult(w http.ResponseWriter, r *http.Request) {
	if code := r.URL.Query().Get("response_code"); code != "" {
		h.verifier.ConfirmClientReturn(r.PathValue("id"), bearerToken(r), code)
	}
	result, err := h.verifier.GetResult(r.PathValue("id"), bearerToken(r))
	if err != nil {
		writeOAuthError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

// bearerToken is the token of an "Authorization: Bearer" header, or "".
func bearerToken(r *http.Request) string {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}
