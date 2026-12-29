package oidcserver

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oidcclients"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
)

// oneBrowser is a server that is always asked by the same browser: it keeps the
// cookies, and sends them with each request.
type oneBrowser struct {
	server http.Handler
	mu     sync.Mutex
	jar    []*http.Cookie
}

func (b *oneBrowser) cookies() []*http.Cookie {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.jar)
}

func (b *oneBrowser) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	for _, cookie := range b.cookies() {
		r.AddCookie(cookie)
	}
	b.server.ServeHTTP(w, r)
	set := (&http.Response{Header: w.Header()}).Cookies()
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, cookie := range set {
		b.jar = append(slices.DeleteFunc(b.jar, func(c *http.Cookie) bool { return c.Name == cookie.Name }), cookie)
	}
}

// authorize starts a login, as the client does, and returns its login page.
func (b *retentionBridge) authorize(t *testing.T) (loginURL string) {
	t.Helper()
	return b.get(t, retentionOrigin+BasePath+"/authorize?"+url.Values{
		"client_id": {"keycloak"}, "response_type": {"code"}, "scope": {"openid pid"},
		"redirect_uri": {retentionRedirect}, "state": {"xyz"},
		"code_challenge": {oidcS256Challenge(retentionVerifier)}, "code_challenge_method": {"S256"},
	}.Encode(), http.StatusFound).Header().Get("Location")
}

// presentHere is the correct presentation of a wallet on the same device. It
// returns where the wallet sends the person.
func (b *retentionBridge) presentHere(t *testing.T, loginURL string) (returnURL string) {
	t.Helper()
	id, ok := b.storage.internalStore().getSameDevice(loginID(t, loginURL))
	if !ok {
		t.Fatal("no session for a wallet on this device")
	}
	b.sessions.UpdateVerificationResult(id, "verified",
		map[string]map[string]any{requestedCredentialID: {"given_name": retentionName}}, retentionSubject, "")
	v, _ := b.sessions.FindVerification(id)
	return verifier.ReturnURI(v)
}

// sameDeviceStart opens a login and answers it with a wallet on the same
// device. It returns where the wallet sends the person, and the browser's
// cookies.
func sameDeviceStart(t *testing.T, b *retentionBridge) (loginURL, returnURL string, cookies []*http.Cookie) {
	t.Helper()
	loginURL = b.authorize(t)
	b.get(t, loginURL, http.StatusOK)
	return loginURL, b.presentHere(t, loginURL), b.handler.(*oneBrowser).cookies()
}

func loginID(t *testing.T, loginURL string) string {
	t.Helper()
	u, err := url.Parse(loginURL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("id")
}

// visit is a request of a browser that has these cookies and no other.
func (b *retentionBridge) visit(target string, cookies []*http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	b.handler.(*oneBrowser).server.ServeHTTP(rec, req)
	return rec
}

func TestSameDeviceLoginNeedsTheReturn(t *testing.T) {
	b := newRetentionBridge(t)
	loginURL, returnURL, cookies := sameDeviceStart(t, b)
	if len(cookies) != 1 || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode || cookies[0].Path != "/" || cookies[0].Domain != "" || !strings.HasPrefix(cookies[0].Name, "__Host-") {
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
	sameDevice, _ := store.getSameDevice(ar.id)
	crossDevice, _ := store.getVerificationSession(ar.id)
	for _, id := range []string{sameDevice, crossDevice} {
		if _, ok := b.sessions.FindVerification(id); ok || id == "" {
			t.Errorf("the session %q is still there", id)
		}
	}
}

// Browsers that did not start the login.
var otherBrowsers = map[string][]*http.Cookie{
	"no cookie":       nil,
	"another cookie":  {{Name: "x", Value: "y"}},
	"another browser": {{Name: browserCookie, Value: "wrong"}},
	"an empty cookie": {{Name: browserCookie, Value: ""}},
}

// Somebody starts a login and sends the request of its page to a person. The
// person presents the credential, and comes back in their own browser.
func TestSameDeviceLoginRefusesAnotherBrowser(t *testing.T) {
	for name, other := range otherBrowsers {
		t.Run(name, func(t *testing.T) {
			b := newRetentionBridge(t)
			loginURL, returnURL, cookies := sameDeviceStart(t, b)
			id, _ := b.storage.internalStore().getSameDevice(loginID(t, loginURL))
			if rec := b.visit(returnURL, other); rec.Code != http.StatusForbidden {
				t.Fatalf("the return in another browser = %d, want 403", rec.Code)
			}
			if _, ok := b.sessions.FindVerification(id); ok {
				t.Error("the presentation of the person is still in memory")
			}
			// The one who started the login gets nothing, not even with the code.
			if rec := b.visit(returnURL, cookies); rec.Code != http.StatusForbidden {
				t.Errorf("the code after a refused return = %d, want 403", rec.Code)
			}
			// Their page still works, with another request for this device: it can
			// be the person, with a wallet that opened another browser.
			if rec := b.visit(loginURL, cookies); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<svg") {
				t.Fatalf("the page after a refused return = %d %s", rec.Code, rec.Body)
			}
			if rec := b.visit(b.presentHere(t, loginURL), cookies); rec.Code != http.StatusSeeOther {
				t.Errorf("a second presentation = %d, want 303", rec.Code)
			}
		})
	}
}

// Somebody starts a login and sends the address of its page, without opening
// it. The person must not be able to end that login.
func TestTheLoginPageIsOnlyForTheBrowserThatStartedIt(t *testing.T) {
	for name, other := range otherBrowsers {
		t.Run(name, func(t *testing.T) {
			b := newRetentionBridge(t)
			loginURL := b.authorize(t)
			if rec := b.visit(loginURL, other); rec.Code != http.StatusForbidden || strings.Contains(rec.Body.String(), "openid4vp") || len(rec.Result().Cookies()) > 0 {
				t.Errorf("the page in another browser = %d %s", rec.Code, rec.Body)
			}

			// Nor get the code of a login that has ended.
			b.get(t, loginURL, http.StatusOK)
			done := b.get(t, b.presentHere(t, loginURL), http.StatusSeeOther)
			callback := done.Header().Get("Location")
			for _, target := range []string{loginURL, callback} {
				if rec := b.visit(target, other); strings.Contains(rec.Header().Get("Location"), "code=") || rec.Code < 400 {
					t.Errorf("%s in another browser = %d %s", target, rec.Code, rec.Header().Get("Location"))
				}
			}
			if back := b.get(t, callback, http.StatusFound).Header().Get("Location"); !strings.Contains(back, "code=") {
				t.Errorf("the browser that started the login went to %q", back)
			}
		})
	}
}

func TestTwoLoginsInOneBrowser(t *testing.T) {
	b := newRetentionBridge(t)
	first, second := b.authorize(t), b.authorize(t)
	for _, loginURL := range []string{first, second} {
		b.get(t, loginURL, http.StatusOK)
		b.get(t, b.presentHere(t, loginURL), http.StatusSeeOther)
	}
}

// Without BindBrowser there is no login, never a login for any browser.
func TestALoginNeedsABrowser(t *testing.T) {
	b := newRetentionBridge(t)
	if _, err := b.storage.CreateAuthRequest(t.Context(), &oidc.AuthRequest{CodeChallenge: "x", CodeChallengeMethod: oidc.CodeChallengeMethodS256}, ""); err == nil {
		t.Error("accepted")
	}
	if (&authRequest{}).startedWith("") {
		t.Error("a login without a browser is of a browser without a cookie")
	}
}

// A browser can ask for the page twice at the same time.
func TestTheFirstLoadsOfThePageHaveTheSameRequest(t *testing.T) {
	b := newRetentionBridge(t)
	loginURL := b.authorize(t)
	pages := make([]string, 8)
	var wg sync.WaitGroup
	for i := range pages {
		wg.Go(func() { pages[i] = b.visit(loginURL, b.handler.(*oneBrowser).cookies()).Body.String() })
	}
	wg.Wait()
	for _, page := range pages {
		if page != pages[0] || !strings.Contains(page, "openid4vp") {
			t.Fatal("the loads of the page have different requests")
		}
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

// The link has the request of this device, and the QR code the one of another
// device: that phone has no cookie of this browser, so it must not be sent here.
func TestTheLinkAndTheQRCodeHaveTheirOwnRequest(t *testing.T) {
	b := newRetentionBridge(t)
	loginURL := b.authorize(t)
	page := html.UnescapeString(b.get(t, loginURL, http.StatusOK).Body.String())
	store := b.storage.internalStore()
	here, _ := store.getSameDevice(loginID(t, loginURL))
	phone, _ := store.getVerificationSession(loginID(t, loginURL))

	_, link, _ := strings.Cut(page, `href="openid4vp://?`)
	link, _, _ = strings.Cut(link, `"`)
	if !strings.Contains(link, here) {
		t.Fatalf("the link %q does not have the request of this device", link)
	}
	want, err := qrSVG("openid4vp://?" + strings.Replace(link, here, phone, 1))
	if err != nil || !strings.Contains(page, string(want)) {
		t.Errorf("the QR code does not have the request of another device (%v)", err)
	}

	if code, _ := b.sessions.UpdateVerificationResult(phone, "verified",
		map[string]map[string]any{requestedCredentialID: {}}, retentionSubject, ""); code != "" {
		t.Error("the phone is sent to a browser that did not start the login")
	}
	b.get(t, loginURL, http.StatusSeeOther)
}

// Only the start of a login gives the cookie, and it lives as long as the login.
func TestOnlyTheStartOfALoginGivesTheCookie(t *testing.T) {
	provider := BindBrowser(http.NotFoundHandler())
	for path, want := range map[string]int{"/authorize": 1, "/authorize/callback": 0, "/keys": 0} {
		rec := httptest.NewRecorder()
		provider.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		cookies := rec.Result().Cookies()
		if len(cookies) != want || (want == 1 && cookies[0].MaxAge != int(authRequestTTL.Seconds())) {
			t.Errorf("%s: cookies = %v, want %d", path, cookies, want)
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
