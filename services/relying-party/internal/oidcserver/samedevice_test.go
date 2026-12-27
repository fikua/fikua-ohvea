package oidcserver

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oidcclients"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
)

// sameDeviceStart opens a login and answers it with a wallet on the same
// device. It returns where the wallet sends the person, and the browser's
// cookies.
func sameDeviceStart(t *testing.T, b *retentionBridge) (loginURL, returnURL string, cookies []*http.Cookie) {
	t.Helper()
	rec := b.get(t, retentionOrigin+BasePath+"/authorize?"+url.Values{
		"client_id": {"keycloak"}, "response_type": {"code"}, "scope": {"openid pid"},
		"redirect_uri": {retentionRedirect}, "state": {"xyz"},
		"code_challenge": {oidcS256Challenge(retentionVerifier)}, "code_challenge_method": {"S256"},
	}.Encode(), http.StatusFound)
	loginURL = rec.Header().Get("Location")
	page := b.get(t, loginURL, http.StatusOK)

	login, ok := b.storage.internalStore().getSameDevice(loginID(t, loginURL))
	if !ok {
		t.Fatal("no session for a wallet on this device")
	}
	b.sessions.UpdateVerificationResult(login.sessionID, "verified",
		map[string]map[string]any{requestedCredentialID: {"given_name": retentionName}}, retentionSubject, "")
	v, _ := b.sessions.FindVerification(login.sessionID)
	return loginURL, verifier.ReturnURI(v), page.Result().Cookies()
}

func loginID(t *testing.T, loginURL string) string {
	t.Helper()
	u, err := url.Parse(loginURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("id")
}

func (b *retentionBridge) visit(target string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	b.handler.ServeHTTP(rec, req)
	return rec
}

func TestSameDeviceLoginNeedsTheReturn(t *testing.T) {
	b := newRetentionBridge(t)
	loginURL, returnURL, cookies := sameDeviceStart(t, b)
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != LoginPath {
		t.Fatalf("cookies = %v", cookies)
	}

	// The presentation is correct, but nobody came back yet.
	if rec := b.visit(loginURL, cookies); rec.Code != http.StatusOK {
		t.Fatalf("before the return = %d, want the page to wait", rec.Code)
	}
	rec := b.visit(returnURL, cookies)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("the return = %d %s, want 303", rec.Code, rec.Body)
	}
	ar, _ := b.storage.internalStore().getAuthRequest(loginID(t, loginURL))
	if !ar.Done() || ar.claims["given_name"] != retentionName {
		t.Errorf("login done = %v, claims = %v", ar.Done(), ar.claims)
	}
	// Both sessions are gone.
	store := b.storage.internalStore()
	login, _ := store.getSameDevice(ar.id)
	crossDevice, _ := store.getVerificationSession(ar.id)
	for _, id := range []string{login.sessionID, crossDevice} {
		if _, ok := b.sessions.FindVerification(id); ok || id == "" {
			t.Errorf("the session %q is still there", id)
		}
	}
}

// Somebody starts a login and sends its link to a person. The person presents
// the credential: their browser is not the one that started it.
func TestSameDeviceLoginRefusesAnotherBrowser(t *testing.T) {
	other := []*http.Cookie{{Name: "x", Value: "y"}}
	for name, forge := range map[string]func(id string) []*http.Cookie{
		"no cookie":       func(string) []*http.Cookie { return nil },
		"another cookie":  func(string) []*http.Cookie { return other },
		"another login's": func(id string) []*http.Cookie { return []*http.Cookie{{Name: browserCookie(id), Value: "wrong"}} },
		"an empty cookie": func(id string) []*http.Cookie { return []*http.Cookie{{Name: browserCookie(id), Value: ""}} },
	} {
		t.Run(name, func(t *testing.T) {
			b := newRetentionBridge(t)
			loginURL, returnURL, cookies := sameDeviceStart(t, b)
			id := loginID(t, loginURL)
			if rec := b.visit(returnURL, forge(id)); rec.Code != http.StatusForbidden {
				t.Fatalf("the return in another browser = %d, want 403", rec.Code)
			}
			// The one who started the login gets nothing, not even with the code.
			for _, target := range []string{loginURL, returnURL} {
				if rec := b.visit(target, cookies); rec.Code == http.StatusSeeOther || rec.Code == http.StatusFound {
					t.Errorf("%s = %d: the login of the other person ended", target, rec.Code)
				}
			}
			login, _ := b.storage.internalStore().getSameDevice(id)
			if _, ok := b.sessions.FindVerification(login.sessionID); ok {
				t.Error("the presentation of the person is still in memory")
			}
		})
	}
}

func TestSameDeviceLoginRefusesAWrongCode(t *testing.T) {
	b := newRetentionBridge(t)
	loginURL, returnURL, cookies := sameDeviceStart(t, b)
	if rec := b.visit(loginURL+"&response_code=wrong", cookies); rec.Code != http.StatusForbidden {
		t.Fatalf("a wrong code = %d, want 403", rec.Code)
	}
	// A guess does not break the login of the person.
	if rec := b.visit(returnURL, cookies); rec.Code != http.StatusSeeOther {
		t.Fatalf("the right code after a wrong one = %d, want 303", rec.Code)
	}
}

func TestLoginPageHasAQRCodeUnlessTheClientRefusesIt(t *testing.T) {
	for sameDeviceOnly, want := range map[bool]bool{false: true, true: false} {
		b := newRetentionBridgeWith(t, sameDeviceOnly)
		page := b.get(t, b.start(t), http.StatusOK).Body.String()
		if got := strings.Contains(page, "<svg"); got != want {
			t.Errorf("same_device_only %v: QR code = %v, want %v", sameDeviceOnly, got, want)
		}
		if !strings.Contains(page, `href="openid4vp://?`) {
			t.Errorf("same_device_only %v: no link for a wallet on this device", sameDeviceOnly)
		}
	}
}

// newRetentionBridgeWith is newRetentionBridge, for a client with or without the
// QR code.
func newRetentionBridgeWith(t *testing.T, sameDeviceOnly bool) *retentionBridge {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(path, fmt.Appendf(nil, `
clients:
  - client_id: keycloak
    token_endpoint_auth_method: none
    redirect_uris: [%q]
    scope: "openid"
    same_device_only: %v
credential_scopes:
  - name: pid
    credential_type: "eu.europa.ec.eudi.pid.1"
`, retentionRedirect, sameDeviceOnly), 0o600); err != nil {
		t.Fatal(err)
	}
	registry, err := oidcclients.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	b := newRetentionBridge(t)
	*b.storage.clients = *registry
	return b
}
