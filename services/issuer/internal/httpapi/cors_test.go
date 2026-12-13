package httpapi

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

const walletOrigin = "https://ohvea-wallet.fikua.com"

func TestWithCORSSetsHeadersOnOrdinaryRequest(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set("Origin", walletOrigin)
	rec := httptest.NewRecorder()

	WithCORS(next, "").ServeHTTP(rec, req)

	if !called {
		t.Error("WithCORS must call through to next for a non-OPTIONS request")
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("Access-Control-Allow-Origin = %q, want \"*\"", got)
	}
	if rec.Header().Get("Access-Control-Allow-Methods") == "" {
		t.Error("Access-Control-Allow-Methods must be set")
	}
	if rec.Header().Get("Access-Control-Allow-Headers") == "" {
		t.Error("Access-Control-Allow-Headers must be set")
	}
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (from next)", rec.Code)
	}
}

func TestWithCORSShortCircuitsPreflight(t *testing.T) {
	called := false
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	})

	req := httptest.NewRequest(http.MethodOptions, "/oid4vci/v1/credential", nil)
	req.Header.Set("Origin", walletOrigin)
	req.Header.Set("Access-Control-Request-Method", "POST")
	rec := httptest.NewRecorder()

	WithCORS(next, "").ServeHTTP(rec, req)

	if called {
		t.Error("WithCORS must not call next for an OPTIONS preflight request")
	}
	if rec.Code != http.StatusNoContent {
		t.Errorf("status = %d, want 204", rec.Code)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("Access-Control-Allow-Origin = %q, want \"*\"", got)
	}
}

func TestCORSCredentialsOnlyForThePortal(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	h := WithCORS(next, "https://portal.example.test")
	for origin, want := range map[string]string{"https://portal.example.test": "https://portal.example.test", "https://wallet.example.test": "*"} {
		req := httptest.NewRequest(http.MethodGet, "/oid4vci/v1/issuance", nil)
		req.Header.Set("Origin", origin)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		creds := rec.Header().Get("Access-Control-Allow-Credentials")
		if rec.Header().Get("Access-Control-Allow-Origin") != want || (creds == "true") != (want != "*") {
			t.Errorf("%s: allow-origin %q, credentials %q", origin, rec.Header().Get("Access-Control-Allow-Origin"), creds)
		}
	}
}
