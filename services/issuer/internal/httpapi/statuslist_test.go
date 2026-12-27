package httpapi

import (
	"net/http"
	"testing"

	"github.com/fikua/fikua-ohvea/internal/statuslist"
)

func TestTheStatusListHasTwoForms(t *testing.T) {
	srv, _ := newServer(t)
	for accept, want := range map[string]string{
		"":                      statuslist.MediaTypeJWT,
		"*/*":                   statuslist.MediaTypeJWT,
		statuslist.MediaTypeJWT: statuslist.MediaTypeJWT,
		statuslist.MediaTypeCWT: statuslist.MediaTypeCWT,
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/oid4vci/v1/status-list/pid", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Accept", accept)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if got := resp.Header.Get("Content-Type"); resp.StatusCode != http.StatusOK || got != want || resp.Header.Get("Vary") != "Accept" {
			t.Errorf("Accept %q: %d %q", accept, resp.StatusCode, got)
		}
	}
}
