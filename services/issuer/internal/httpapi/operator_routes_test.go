package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/issuance"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
)

var operatorRoutes = []struct{ method, path string }{
	{http.MethodGet, "/oid4vci/v1/issuance"},
	{http.MethodPost, "/oid4vci/v1/issuance"},
	{http.MethodPost, "/oid4vci/v1/issuance/some-id/revoke"},
}

func operatorMux(t *testing.T, guard func(http.HandlerFunc) http.HandlerFunc) *http.ServeMux {
	t.Helper()
	svc := issuance.NewService(testBaseURL, signingKey(t), session.NewStore(), issuance.NewStore(), nil, nil, issuance.Credentials{})
	h := NewHandler(testBaseURL, nil, nil, signingKey(t), svc, nil, nil, nil)
	if guard != nil {
		h.ProtectOperatorRoutes(guard)
	}
	mux := http.NewServeMux()
	h.Routes(mux)
	return mux
}

func TestOperatorRoutesClosedWithoutIdentityProvider(t *testing.T) {
	mux := operatorMux(t, nil)
	for _, rt := range operatorRoutes {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(rt.method, rt.path, strings.NewReader("{}")))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s = %d, want 503", rt.method, rt.path, rec.Code)
		}
	}
}

func TestOperatorRoutesGoThroughTheGuard(t *testing.T) {
	var guarded []string
	guard := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			guarded = append(guarded, r.Method+" "+r.URL.Path)
			w.WriteHeader(http.StatusUnauthorized)
		}
	}
	mux := operatorMux(t, guard)
	for _, rt := range operatorRoutes {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, httptest.NewRequest(rt.method, rt.path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s = %d, want the guard's 401", rt.method, rt.path, rec.Code)
		}
	}
	if len(guarded) != len(operatorRoutes) {
		t.Fatalf("guarded = %v", guarded)
	}
	// The protocol routes do not go through it.
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oid4vci/v1/jwks", nil))
	if rec.Code != http.StatusOK || len(guarded) != len(operatorRoutes) {
		t.Fatalf("jwks = %d, guarded = %v", rec.Code, guarded)
	}
}
