package httpapi

import (
	"context"
	"errors"
	"testing"

	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
)

func TestOAuthClass(t *testing.T) {
	if code, client := oauthClass(oauth2.BadRequest(oauth2.InvalidRequest, "x")); code != oauth2.InvalidRequest || !client {
		t.Errorf("4xx = %s %v", code, client)
	}
	if code, client := oauthClass(errors.New("boom")); code != "server_error" || client {
		t.Errorf("plain error = %s %v", code, client)
	}
}

func TestCountResultDoesNotPanic(t *testing.T) {
	countResult(context.Background(), verifier.Result{Status: verifier.StatusSuccess})
	countResult(context.Background(), verifier.Result{Status: verifier.StatusError, Error: "invalid_presentation"})
}
