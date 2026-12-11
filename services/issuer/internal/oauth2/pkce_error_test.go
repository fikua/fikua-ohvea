package oauth2_test

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

func TestVerifyPKCES256(t *testing.T) {
	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	if !oauth2.VerifyPKCES256(verifier, challenge) {
		t.Error("the verifier that produced the challenge must verify")
	}
	if oauth2.VerifyPKCES256("another-verifier", challenge) {
		t.Error("a different verifier must not verify")
	}
	if oauth2.VerifyPKCES256(verifier, "") {
		t.Error("an empty challenge must not verify")
	}
}

func TestErrorConstructorsCarryStatusAndBody(t *testing.T) {
	for _, tc := range []struct {
		name   string
		exc    *oauth2.Exception
		status int
	}{
		{"bad request", oauth2.BadRequest(oauth2.InvalidRequest, "bad"), http.StatusBadRequest},
		{"unauthorized", oauth2.Unauthorized(oauth2.InvalidClient, "bad"), http.StatusUnauthorized},
		{"unavailable", oauth2.ServiceUnavailable(oauth2.InvalidRequest, "bad"), http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.exc.HTTPStatus != tc.status {
				t.Errorf("status = %d, want %d", tc.exc.HTTPStatus, tc.status)
			}
			if tc.exc.Err.Description != "bad" {
				t.Errorf("description = %q", tc.exc.Err.Description)
			}
		})
	}
	if got := oauth2.BadRequest(oauth2.InvalidGrant, "Invalid authorization code").Error(); got != "invalid_grant: Invalid authorization code" {
		t.Errorf("Error() = %q", got)
	}
}
