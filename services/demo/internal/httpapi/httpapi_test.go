package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

type fakeCase struct{}

func (fakeCase) ID() string { return "fake" }
func (fakeCase) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /cases/fake/x", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTeapot) })
}

func TestCasesHealthAndCORSForThePortalOnly(t *testing.T) {
	h := Handler("https://demo.example.test", fakeCase{})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health = %d", rec.Code)
	}

	req := httptest.NewRequest(http.MethodGet, "/cases/fake/x", nil)
	req.Header.Set("Origin", "https://demo.example.test")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTeapot || rec.Header().Get("Access-Control-Allow-Origin") != "https://demo.example.test" ||
		rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("portal = %d %v", rec.Code, rec.Header())
	}

	req = httptest.NewRequest(http.MethodOptions, "/cases/fake/x", nil)
	req.Header.Set("Origin", "https://evil.example.test")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("other origin = %d %v", rec.Code, rec.Header())
	}
}
