package httpapi

import (
	"net/http/httptest"
	"testing"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

// A wallet that gets 503 has to know when to try again.
func TestOnlyA503SaysWhenToTryAgain(t *testing.T) {
	for err, want := range map[error]string{
		oauth2.ServiceUnavailable(oauth2.ServerError, "x"): "10",
		oauth2.BadRequest(oauth2.InvalidRequest, "x"):      "",
	} {
		rec := httptest.NewRecorder()
		writeOAuthError(rec, err)
		if got := rec.Header().Get("Retry-After"); got != want {
			t.Errorf("%v: Retry-After = %q, want %q", err, got, want)
		}
	}
}
