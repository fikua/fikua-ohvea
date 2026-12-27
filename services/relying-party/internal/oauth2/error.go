// Package oauth2 holds the OAuth2 error model (RFC 6749 §5.2 body plus the
// HTTP status it is served with) the OID4VP Verifier's endpoints report
// failures with.
package oauth2

import "net/http"

// InvalidRequest is the OAuth2 error code for a malformed or unusable
// request, per RFC 6749 §5.2.
const InvalidRequest = "invalid_request"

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

// NotFound builds a 404 Exception — for a session or resource that never
// existed or has expired. Distinct from BadRequest because the OID4VP
// Verifier's request and result endpoints are addressed by a path id, and a
// wallet or a polling frontend needs "that id is gone" to read differently
// from "your request was malformed".
func NotFound(code, description string) *Exception {
	return &Exception{HTTPStatus: 404, Err: Error{Code: code, Description: description}}
}

// Unauthorized is a request without a known client (RFC 6749 §5.2).
func Unauthorized(code, description string) *Exception {
	return &Exception{HTTPStatus: http.StatusUnauthorized, Err: Error{Code: code, Description: description}}
}

// InvalidClient is the error code for an unknown client (RFC 6749 §5.2).
const InvalidClient = "invalid_client"
