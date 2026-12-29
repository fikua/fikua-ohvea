// Package oauth2 holds the OAuth2 / OID4VCI mechanics shared by this
// issuer's two roles — Credential Issuer (resource server) and
// Authorization Server: the error model, DPoP proof validation, ATCA
// client attestation, PKCE verification and RFC 9068 JWT access token
// minting.
package oauth2

// Error codes, per OID4VCI 1.0 Final §8.3.1 and OAuth2 core.
const (
	InvalidRequest = "invalid_request"
	// ServerError (RFC 6749 §4.1.2.1) is the issuer's own failure, with a
	// 5xx status: signing, encoding, a service it depends on.
	ServerError   = "server_error"
	InvalidGrant  = "invalid_grant"
	InvalidClient = "invalid_client"
	// InvalidToken, per RFC 6750 §3.1, covers every way an access token
	// presented at /credential can fail: malformed, badly signed, expired,
	// revoked, minted for another audience, or not matching the DPoP key
	// it was bound to.
	InvalidToken = "invalid_token"
	// InvalidClientAttestation, per ATCA draft-07 §6.2, MAY be used
	// alongside the more general invalid_client when a client
	// attestation or its proof-of-possession fails verification.
	InvalidClientAttestation = "invalid_client_attestation"
	// UnsupportedResponseType, per RFC 6749 §4.1.2.1, is returned when
	// response_type isn't one this authorization server supports — it
	// only ever supports "code" (FAPI 2.0 Security Profile §5.3.2.2-1
	// forbids hybrid/implicit response types like "code id_token").
	UnsupportedResponseType        = "unsupported_response_type"
	UnsupportedGrantType           = "unsupported_grant_type"
	InvalidProof                   = "invalid_proof"
	InvalidNonce                   = "invalid_nonce"
	UnknownCredentialConfiguration = "unknown_credential_configuration"
	UnknownCredentialIdentifier    = "unknown_credential_identifier"
	InvalidCredentialRequest       = "invalid_credential_request"
	InvalidEncryptionParameters    = "invalid_encryption_parameters"
	CredentialRequestDenied        = "credential_request_denied"
)

// Error is the OAuth2/OID4VCI error response body: {"error": "...",
// "error_description": "..."}. Description is omitted from the JSON
// entirely when empty.
type Error struct {
	Code        string `json:"error"`
	Description string `json:"error_description,omitempty"`
}

// Exception pairs an Error with the HTTP status it should be served with.
// It's a plain error value, not a panic/recover mechanism — handlers
// return it and the caller writes the response.
type Exception struct {
	HTTPStatus int
	Err        Error
}

func (e *Exception) Error() string {
	return e.Err.Code + ": " + e.Err.Description
}

// BadRequest builds a 400 Exception.
func BadRequest(code, description string) *Exception {
	return &Exception{HTTPStatus: 400, Err: Error{Code: code, Description: description}}
}

// Unauthorized builds a 401 Exception.
func Unauthorized(code, description string) *Exception {
	return &Exception{HTTPStatus: 401, Err: Error{Code: code, Description: description}}
}

// ServiceUnavailable builds a 503 Exception.
func ServiceUnavailable(code, description string) *Exception {
	return &Exception{HTTPStatus: 503, Err: Error{Code: code, Description: description}}
}
