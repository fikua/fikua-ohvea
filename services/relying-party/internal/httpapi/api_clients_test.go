package httpapi_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fikua/fikua-ohvea/internal/accesscert"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
)

type oneClient struct{}

func (oneClient) AuthenticateAPI(id, secret, use string) (known, allowed bool) {
	return id == "demo" && secret == "s", use == ""
}

func TestOnlyKnownClientsCreateSessions(t *testing.T) {
	service := verifier.NewService(testBaseURL, accesscert.NewTestKey(t), session.NewStore(), "", nil)
	mux := http.NewServeMux()
	httpapi.NewHandler(service).WithClients(oneClient{}).Routes(mux)
	for _, tc := range []struct {
		id, secret, body string
		want             int
	}{
		{"demo", "s", "", http.StatusCreated},
		{"demo", "s", `{"intended_use":"other"}`, http.StatusBadRequest},
		{"demo", "x", "", http.StatusUnauthorized},
		{"", "", "", http.StatusUnauthorized},
	} {
		r := httptest.NewRequest(http.MethodPost, "/oid4vp/v1/session", strings.NewReader(tc.body))
		if tc.id != "" {
			r.SetBasicAuth(tc.id, tc.secret)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != tc.want || (w.Code == http.StatusUnauthorized) != (w.Header().Get("WWW-Authenticate") != "") {
			t.Errorf("%+v: %d %s", tc, w.Code, w.Body)
		}
	}
}
