package httpapi

import (
	"errors"
	"testing"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

func TestOAuthClass(t *testing.T) {
	if code, client := oauthClass(oauth2.ServiceUnavailable(oauth2.ServerError, "x")); code != oauth2.ServerError || client {
		t.Errorf("5xx = %s %v", code, client)
	}
	if code, client := oauthClass(errors.New("boom")); code != "server_error" || client {
		t.Errorf("plain error = %s %v", code, client)
	}
	if code, client := oauthClass(oauth2.BadRequest(oauth2.InvalidProof, "x")); code != oauth2.InvalidProof || !client {
		t.Errorf("4xx = %s %v", code, client)
	}
}
