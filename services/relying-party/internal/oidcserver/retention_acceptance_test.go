package oidcserver

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oidcclients"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
)

// Acceptance tests of issue #171 for a login through the OpenID Connect
// bridge ("acceso con Keycloak"). The requests go to the router without a
// socket: a network connection stops the fake clock of testing/synctest, so
// newTestBridge cannot be used here.

const (
	retentionOrigin   = "http://bridge.example.test"
	retentionName     = "Testperson-Retention"
	retentionSubject  = "test-subject-retention"
	retentionVerifier = "test-code-verifier-0123456789-abcdefghijklmno"
	retentionRedirect = "https://keycloak.example.org/callback"
)

type retentionBridge struct {
	handler  http.Handler
	sessions *session.Store
	storage  *Storage
}

// newRetentionBridge is the bridge with one client that receives the
// person's name (release_claims).
func newRetentionBridge(t *testing.T) *retentionBridge {
	t.Helper()
	sessions := session.NewStore()
	return newBridge(t, sessions, newTestVerifierService(t, sessions))
}

func newBridge(t *testing.T, sessions *session.Store, service *verifier.Service) *retentionBridge {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(path, []byte(`
clients:
  - client_id: keycloak
    token_endpoint_auth_method: none
    redirect_uris: ["`+retentionRedirect+`"]
    scope: "openid"
    release_claims: true
credential_scopes:
  - name: pid
    credential_type: "eu.europa.ec.eudi.pid.1"
    claims: ["given_name"]
    intended_use: sign-in
`), 0o600); err != nil {
		t.Fatal(err)
	}
	registry, err := oidcclients.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	storage := NewStorage(registry, testSigningKey(t), retentionOrigin+LoginPath)
	provider, err := op.NewProvider(
		&op.Config{CodeMethodS256: true, GrantTypeRefreshToken: true, SupportedScopes: []string{"openid", "offline_access"}},
		storage, op.StaticIssuer(retentionOrigin+BasePath), op.WithAllowInsecure())
	if err != nil {
		t.Fatal(err)
	}
	login := NewLoginHandler(storage, registry, service, op.AuthCallbackURL(provider), retentionOrigin+BasePath)
	mux := http.NewServeMux()
	mux.Handle("GET "+LoginPath, login)
	mux.Handle(BasePath+"/", http.StripPrefix(BasePath, BindBrowser(provider)))
	return &retentionBridge{handler: &oneBrowser{server: mux}, sessions: sessions, storage: storage}
}

func (b *retentionBridge) get(t *testing.T, target string, wantStatus int) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	b.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	if rec.Code != wantStatus {
		t.Fatalf("GET %s = %d %s, want %d", target, rec.Code, rec.Body, wantStatus)
	}
	return rec
}

// start opens a login and shows its QR code page.
func (b *retentionBridge) start(t *testing.T) (loginURL string) {
	t.Helper()
	rec := b.get(t, retentionOrigin+BasePath+"/authorize?"+url.Values{
		"client_id":             {"keycloak"},
		"response_type":         {"code"},
		"scope":                 {"openid offline_access pid"},
		"redirect_uri":          {retentionRedirect},
		"state":                 {"xyz"},
		"code_challenge":        {oidcS256Challenge(retentionVerifier)},
		"code_challenge_method": {"S256"},
	}.Encode(), http.StatusFound)
	loginURL = rec.Header().Get("Location")
	b.get(t, loginURL, http.StatusOK)
	return loginURL
}

// present is the wallet's correct presentation for a login.
func (b *retentionBridge) present(t *testing.T, loginURL string) {
	t.Helper()
	u, err := url.Parse(loginURL)
	if err != nil {
		t.Fatal(err)
	}
	id, ok := b.storage.internalStore().getVerificationSession(u.Query().Get("id"))
	if !ok {
		t.Fatal("the login has no verification session")
	}
	b.sessions.UpdateVerificationResult(id, "verified",
		map[string]map[string]any{requestedCredentialID: {"given_name": retentionName}}, retentionSubject, "")
}

// finish reloads the login page after the presentation and follows it to the
// authorization code.
func (b *retentionBridge) finish(t *testing.T, loginURL string) (code string) {
	t.Helper()
	done := b.get(t, loginURL, http.StatusSeeOther)
	back := b.get(t, done.Header().Get("Location"), http.StatusFound)
	u, err := url.Parse(back.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if code = u.Query().Get("code"); code == "" {
		t.Fatalf("no authorization code in %q", u)
	}
	return code
}

func (b *retentionBridge) token(form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, retentionOrigin+BasePath+"/oauth/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	b.handler.ServeHTTP(rec, req)
	return rec
}

func (b *retentionBridge) redeem(t *testing.T, code string) {
	t.Helper()
	rec := b.token(url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {retentionRedirect},
		"client_id": {"keycloak"}, "code_verifier": {retentionVerifier},
	})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"id_token"`) {
		t.Fatalf("token = %d %s, want 200 with an id_token", rec.Code, rec.Body)
	}
}

// want checks how many requests, codes and refresh tokens are in memory.
func (b *retentionBridge) want(t *testing.T, requests, codes, refresh int) {
	t.Helper()
	synctest.Wait()
	s := b.storage.internalStore()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.authRequests) != requests || len(s.authCodes) != codes || len(s.refreshTokens) != refresh {
		t.Fatalf("in memory: %d login requests, %d codes, %d refresh tokens; want %d, %d, %d",
			len(s.authRequests), len(s.authCodes), len(s.refreshTokens), requests, codes, refresh)
	}
}

// wantNameInMemory checks that every login request holds the person's name:
// without it, its deletion would prove nothing.
func (b *retentionBridge) wantNameInMemory(t *testing.T) {
	t.Helper()
	s := b.storage.internalStore()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, entry := range s.authRequests {
		if entry.req.claims["given_name"] != retentionName {
			t.Fatalf("claims of the login = %v, want the person's name", entry.req.claims)
		}
	}
}

// Example 5: a login that nobody finished is deleted, request and data. It
// stops before the wallet answers, or with the person's name already in the
// request and the code never redeemed.
func TestRetentionExample5HalfDoneLoginIsGoneAfterItExpires(t *testing.T) {
	t.Run("the wallet never answered", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := newRetentionBridge(t)
			b.start(t)
			b.want(t, 1, 0, 0)
			time.Sleep(10 * time.Minute)
			b.want(t, 0, 0, 0)
		})
	})
	t.Run("the code was never redeemed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			b := newRetentionBridge(t)
			loginURL := b.start(t)
			b.present(t, loginURL)
			b.finish(t, loginURL)
			b.want(t, 1, 1, 0)
			b.wantNameInMemory(t)
			time.Sleep(10 * time.Minute)
			b.want(t, 0, 0, 0)
		})
	})
}

// Example 5, refresh tokens: they carry the person's pseudonym and live 30
// minutes. The issue does not name them; 40 minutes is late for any reading.
func TestRetentionExample5UnusedRefreshTokenIsGoneAfterItExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newRetentionBridge(t)
		loginURL := b.start(t)
		b.present(t, loginURL)
		b.redeem(t, b.finish(t, loginURL))
		b.want(t, 0, 0, 1)
		time.Sleep(40 * time.Minute)
		b.want(t, 0, 0, 0)
	})
}

// Must never happen: a login in progress is cut. A login of 4 minutes
// finishes while an older one, left by somebody else, is deleted.
func TestRetentionNeverCutsALoginInProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newRetentionBridge(t)
		b.start(t)
		time.Sleep(6 * time.Minute)
		loginURL := b.start(t)
		time.Sleep(4 * time.Minute)
		b.want(t, 1, 0, 0)

		b.present(t, loginURL)
		b.redeem(t, b.finish(t, loginURL))
	})
}

// Must never happen: personal data in the logs, from the login to the
// deletion.
func TestRetentionNeverLogsPersonalDataOfALogin(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	synctest.Test(t, func(t *testing.T) {
		b := newRetentionBridge(t)
		redeemed, abandoned := b.start(t), b.start(t)
		b.present(t, redeemed)
		b.present(t, abandoned)
		b.redeem(t, b.finish(t, redeemed))
		b.finish(t, abandoned)
		time.Sleep(40 * time.Minute)
		synctest.Wait()

		slog.Debug("capture-check")
		if !strings.Contains(logs.String(), "capture-check") {
			t.Fatal("the logs are not captured")
		}
		for _, value := range []string{retentionName, retentionSubject} {
			if strings.Contains(logs.String(), value) {
				t.Errorf("the logs contain %q: %s", value, logs.String())
			}
		}
	})
}
