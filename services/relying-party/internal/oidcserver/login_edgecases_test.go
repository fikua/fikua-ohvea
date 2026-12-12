package oidcserver

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestLoginServeHTTPMissingID(t *testing.T) {
	b := newTestBridge(t)
	resp, err := http.Get(b.srv.URL + LoginPath)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

func TestLoginServeHTTPUnknownID(t *testing.T) {
	b := newTestBridge(t)
	resp, err := http.Get(b.srv.URL + LoginPath + "?id=does-not-exist")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

func TestLoginServeHTTPAlreadyDoneRedirects(t *testing.T) {
	b := newTestBridge(t)
	authRequestID, _ := startAuthorize(t, b)

	ar, ok := b.storage.internalStore().getAuthRequest(authRequestID)
	if !ok {
		t.Fatal("expected the AuthRequest to exist")
	}
	ar.subject = "already-done-subject"

	resp, err := noRedirectClient().Get(b.srv.URL + LoginPath + "?id=" + authRequestID)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Errorf("status = %d, want 302 (straight to callback, no second verification session)", resp.StatusCode)
	}
}

func TestLoginUnknownID(t *testing.T) {
	b := newTestBridge(t)
	resp, err := http.Get(b.srv.URL + LoginPath + "?id=does-not-exist")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("status = %d, want 404", resp.StatusCode)
	}
}

// loadLogin loads the login page once and returns the response body.
func loadLogin(t *testing.T, b *testBridge, authRequestID string) (*http.Response, string) {
	t.Helper()
	resp, err := noRedirectClient().Get(b.srv.URL + LoginPath + "?id=" + authRequestID)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func TestLoginPagePendingShowsQRAndRefreshes(t *testing.T) {
	b := newTestBridge(t)
	authRequestID, _ := startAuthorize(t, b)

	resp, body := loadLogin(t, b, authRequestID)
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("status = %d, Cache-Control = %q", resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	for _, want := range []string{`http-equiv="refresh"`, "<svg", `href="openid4vp://?client_id=`, "request_uri="} {
		if !strings.Contains(body, want) {
			t.Errorf("the login page lacks %q", want)
		}
	}
	if strings.Contains(body, "<script") || strings.Contains(body, "ZgotmplZ") {
		t.Error("the login page must have no JavaScript and an intact openid4vp link")
	}
}

func TestLoginVerificationFailed(t *testing.T) {
	b := newTestBridge(t)
	authRequestID, _ := startAuthorize(t, b)
	loadLogin(t, b, authRequestID)

	sessID, ok := b.storage.internalStore().getVerificationSession(authRequestID)
	if !ok {
		t.Fatal("expected a verification session to exist")
	}
	b.sessions.UpdateVerificationResult(sessID, "failed", nil, nil, "", "bad <b>signature</b>")

	resp, body := loadLogin(t, b, authRequestID)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Sign-in failed") {
		t.Fatalf("status = %d body = %s", resp.StatusCode, body)
	}
	if strings.Contains(body, `http-equiv="refresh"`) {
		t.Error("a failed login must stop reloading")
	}
	if strings.Contains(body, "<b>signature</b>") {
		t.Error("the error text must be escaped")
	}
}

// TestLoginVerifiedWithNoSubjectID covers the login's defensive check: a
// "verified" status with an empty SubjectID should never happen
// (internal/verifier always derives one on success), but if it somehow
// did, this bridge must refuse to complete the AuthRequest rather than
// mint an ID Token for an empty subject.
func TestLoginVerifiedWithNoSubjectID(t *testing.T) {
	b := newTestBridge(t)
	authRequestID, _ := startAuthorize(t, b)
	loadLogin(t, b, authRequestID)

	sessID, ok := b.storage.internalStore().getVerificationSession(authRequestID)
	if !ok {
		t.Fatal("expected a verification session to exist")
	}
	b.sessions.UpdateVerificationResult(sessID, "verified", map[string]string{"requested_credential": "vp"}, map[string]map[string]any{}, "", "")

	if resp, _ := loadLogin(t, b, authRequestID); resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	ar, _ := b.storage.internalStore().getAuthRequest(authRequestID)
	if ar.Done() {
		t.Error("an AuthRequest must not be completed from a verified result with an empty SubjectID")
	}
}
