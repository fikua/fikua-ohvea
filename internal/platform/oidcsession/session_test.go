package oidcsession

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/fikua/fikua-ohvea/internal/platform/jwks"
)

const (
	issuerURL = "https://auth.example.test/realms/ohvea"
	frontURL  = "https://demo.example.test"
	callback  = "https://demo-api.example.test/auth/callback"
	clientID  = "ohvea-demo"
	secret    = "client-secret"
	cookie    = "__Host-test-session"
)

// provider is a fake OpenID Provider: keys, token and revocation endpoints.
type provider struct {
	t         *testing.T
	key       jwk.Key
	srv       *httptest.Server
	challenge string
	nonce     string
	grants    []string
	revoked   atomic.Int32
	expiresIn int
}

func newProvider(t *testing.T) *provider {
	t.Helper()
	raw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, _ := jwk.Import(raw)
	_ = key.Set(jwk.KeyIDKey, "k1")
	p := &provider{t: t, key: key, expiresIn: 300}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /certs", func(w http.ResponseWriter, _ *http.Request) {
		pub, _ := key.PublicKey()
		set := jwk.NewSet()
		_ = set.AddKey(pub)
		_ = json.NewEncoder(w).Encode(set)
	})
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("POST /revoke", func(w http.ResponseWriter, r *http.Request) {
		if id, sec, _ := r.BasicAuth(); id == clientID && sec == secret {
			p.revoked.Add(1)
		}
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *provider) token(w http.ResponseWriter, r *http.Request) {
	if id, sec, ok := r.BasicAuth(); !ok || id != clientID || sec != secret {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_ = r.ParseForm()
	grant := r.PostForm.Get("grant_type")
	p.grants = append(p.grants, grant)
	nonce := ""
	switch grant {
	case "authorization_code":
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if r.PostForm.Get("code") != "the-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != p.challenge {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		nonce = p.nonce
	case "refresh_token":
		if r.PostForm.Get("refresh_token") != "refresh-1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "access-1", "expires_in": p.expiresIn,
		"refresh_token": "refresh-1", "refresh_expires_in": 1800,
		"id_token": p.idToken(nonce, clientID),
	})
}

func (p *provider) idToken(nonce, aud string) string {
	tok := jwt.New()
	now := time.Now()
	claims := map[string]any{"iss": issuerURL, "aud": aud, "sub": "user-1", "iat": now.Unix(),
		"exp": now.Add(5 * time.Minute).Unix(), "name": "Erika Mustermann", "given_name": "Erika"}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	for k, v := range claims {
		_ = tok.Set(k, v)
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), p.key))
	if err != nil {
		p.t.Fatal(err)
	}
	return string(signed)
}

type fixture struct {
	p      *provider
	svc    *Service
	mux    *http.ServeMux
	refuse atomic.Bool
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	p := newProvider(t)
	f := &fixture{p: p, mux: http.NewServeMux()}
	verifier := IDTokenVerifier{Issuer: issuerURL, ClientID: clientID, Keys: jwks.New(p.srv.URL+"/certs", nil)}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	svc, err := New(Config{
		Issuer: issuerURL, TokenURL: p.srv.URL + "/token", ClientID: clientID, ClientSecret: secret,
		AuthParams: url.Values{"kc_idp_hint": {"eudi-wallet"}}, CallbackURL: callback, FrontURL: frontURL,
		CookieName: cookie, Key: key,
		Accept: func(ctx context.Context, tk Tokens) (Identity, error) {
			if f.refuse.Load() {
				return Identity{}, &Refusal{Reason: "not_allowed"}
			}
			tok, err := verifier.Verify(ctx, tk.IDToken, tk.Nonce)
			if err != nil {
				return Identity{}, err
			}
			sub, _ := tok.Subject()
			var given string
			_ = tok.Get("given_name", &given)
			return Identity{Subject: sub, Name: DisplayName(tk.IDToken), Claims: map[string]any{"given_name": given}}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.svc = svc
	svc.Routes(f.mux, "/auth")
	return f
}

func (f *fixture) do(req *http.Request, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	f.mux.ServeHTTP(rec, req)
	return rec
}

func cookieOf(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no cookie %s", name)
	return nil
}

func (f *fixture) login(t *testing.T, ret string) (*http.Cookie, url.Values) {
	t.Helper()
	rec := f.do(httptest.NewRequest(http.MethodGet, "/auth/login?return="+url.QueryEscape(ret), nil))
	loc, _ := url.Parse(rec.Header().Get("Location"))
	q := loc.Query()
	if rec.Code != http.StatusFound || !strings.HasPrefix(loc.String(), issuerURL+"/protocol/openid-connect/auth?") ||
		q.Get("kc_idp_hint") != "eudi-wallet" || q.Get("nonce") == "" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("login = %d %s", rec.Code, loc)
	}
	f.p.challenge, f.p.nonce = q.Get("code_challenge"), q.Get("nonce")
	return cookieOf(t, rec, cookie+"-login"), q
}

func (f *fixture) callback(login *http.Cookie, state string) *httptest.ResponseRecorder {
	return f.do(httptest.NewRequest(http.MethodGet, "/auth/callback?code=the-code&state="+state, nil), login)
}

func fromFront(method, path string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Origin", frontURL)
	return req
}

func TestSignInReturnsToThePathAndKeepsTheIdentity(t *testing.T) {
	f := newFixture(t)
	login, q := f.login(t, "/cases/pid-access")
	rec := f.callback(login, q.Get("state"))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != frontURL+"/cases/pid-access" {
		t.Fatalf("callback = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	session := cookieOf(t, rec, cookie)
	if !session.HttpOnly || !session.Secure || session.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie = %+v", session)
	}
	rec = f.do(fromFront(http.MethodGet, "/auth/session"), session)
	var id Identity
	_ = json.Unmarshal(rec.Body.Bytes(), &id)
	if rec.Code != http.StatusOK || id.Subject != "user-1" || id.Name != "Erika Mustermann" || id.Claims["given_name"] != "Erika" {
		t.Fatalf("session = %d %s", rec.Code, rec.Body)
	}
}

func TestReturnPathMustBeLocal(t *testing.T) {
	for in, want := range map[string]string{
		"/cases/x": "/cases/x", "": "", "//evil.example": "", "https://evil.example": "", "/\\evil": "", "cases": "",
	} {
		if got := returnPath(in); got != want {
			t.Errorf("returnPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWrongNonceIsRefused(t *testing.T) {
	f := newFixture(t)
	login, q := f.login(t, "")
	f.p.nonce = "another"
	rec := f.callback(login, q.Get("state"))
	if rec.Header().Get("Location") != frontURL+"?login_error=login_failed" || f.p.revoked.Load() != 1 {
		t.Fatalf("callback = %s, revoked %d", rec.Header().Get("Location"), f.p.revoked.Load())
	}
}

func TestRefusalGoesBackWithItsReason(t *testing.T) {
	f := newFixture(t)
	f.refuse.Store(true)
	login, q := f.login(t, "/cases/pid-access")
	rec := f.callback(login, q.Get("state"))
	if rec.Header().Get("Location") != frontURL+"/cases/pid-access?login_error=not_allowed" {
		t.Fatalf("callback = %s", rec.Header().Get("Location"))
	}
}

func TestCallbackRefusals(t *testing.T) {
	f := newFixture(t)
	login, q := f.login(t, "")
	for name, tc := range map[string]struct {
		query  string
		login  bool
		reason string
	}{
		"no login cookie":  {"code=the-code&state=" + q.Get("state"), false, "login_expired"},
		"other state":      {"code=the-code&state=forged", true, "login_expired"},
		"refused at login": {"error=access_denied&state=" + q.Get("state"), true, "login_refused"},
		"code not valid":   {"code=other&state=" + q.Get("state"), true, "login_failed"},
	} {
		t.Run(name, func(t *testing.T) {
			var cs []*http.Cookie
			if tc.login {
				cs = append(cs, login)
			}
			rec := f.do(httptest.NewRequest(http.MethodGet, "/auth/callback?"+tc.query, nil), cs...)
			if want := frontURL + "?login_error=" + tc.reason; rec.Header().Get("Location") != want {
				t.Fatalf("Location = %s, want %s", rec.Header().Get("Location"), want)
			}
		})
	}
}

func TestLoginExpires(t *testing.T) {
	f := newFixture(t)
	login, q := f.login(t, "")
	f.svc.now = func() time.Time { return time.Now().Add(loginTTL + time.Minute) }
	if rec := f.callback(login, q.Get("state")); rec.Header().Get("Location") != frontURL+"?login_error=login_expired" {
		t.Fatalf("Location = %s", rec.Header().Get("Location"))
	}
}

func TestSessionRenewedAndOnlyFromTheFront(t *testing.T) {
	f := newFixture(t)
	f.p.expiresIn = 10
	login, q := f.login(t, "")
	session := cookieOf(t, f.callback(login, q.Get("state")), cookie)

	if rec := f.do(httptest.NewRequest(http.MethodGet, "/auth/session", nil), session); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no Origin = %d", rec.Code)
	}
	rec := f.do(fromFront(http.MethodGet, "/auth/session"), session)
	if rec.Code != http.StatusOK || len(f.p.grants) != 2 || f.p.grants[1] != "refresh_token" {
		t.Fatalf("renewal = %d, grants %v", rec.Code, f.p.grants)
	}
	cookieOf(t, rec, cookie)

	// A renewal the service no longer accepts ends the session.
	f.refuse.Store(true)
	if rec := f.do(fromFront(http.MethodGet, "/auth/session"), session); rec.Code != http.StatusUnauthorized {
		t.Fatalf("refused renewal = %d", rec.Code)
	}
}

func TestLogout(t *testing.T) {
	f := newFixture(t)
	login, q := f.login(t, "")
	session := cookieOf(t, f.callback(login, q.Get("state")), cookie)
	if rec := f.do(httptest.NewRequest(http.MethodPost, "/auth/logout", nil), session); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no Origin = %d", rec.Code)
	}
	rec := f.do(fromFront(http.MethodPost, "/auth/logout"), session)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "/protocol/openid-connect/logout?") ||
		cookieOf(t, rec, cookie).MaxAge >= 0 || f.p.revoked.Load() != 1 {
		t.Fatalf("logout = %d %s", rec.Code, rec.Body)
	}
}

func TestIDTokenVerifier(t *testing.T) {
	p := newProvider(t)
	v := IDTokenVerifier{Issuer: issuerURL, ClientID: clientID, Keys: jwks.New(p.srv.URL+"/certs", nil)}
	ctx := context.Background()
	if _, err := v.Verify(ctx, p.idToken("n1", clientID), "n1"); err != nil {
		t.Fatalf("valid: %v", err)
	}
	if _, err := v.Verify(ctx, p.idToken("", clientID), ""); err != nil {
		t.Fatalf("renewal without nonce: %v", err)
	}
	for name, tok := range map[string]string{
		"other audience": p.idToken("n1", "other-client"),
		"other nonce":    p.idToken("n2", clientID),
		"not a JWT":      "abc",
	} {
		if _, err := v.Verify(ctx, tok, "n1"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestNewRefusesBadConfig(t *testing.T) {
	ok := Config{Key: make([]byte, 32), FrontURL: frontURL, CookieName: cookie, Accept: func(context.Context, Tokens) (Identity, error) { return Identity{}, nil }}
	for name, mutate := range map[string]func(*Config){
		"short key":    func(c *Config) { c.Key = make([]byte, 16) },
		"relative URL": func(c *Config) { c.FrontURL = "demo" },
		"plain cookie": func(c *Config) { c.CookieName = "session" },
		"no Accept":    func(c *Config) { c.Accept = nil },
	} {
		c := ok
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := New(ok); err != nil {
		t.Fatal(err)
	}
	var refusal *Refusal
	if !errors.As(error(&Refusal{Reason: "x"}), &refusal) || refusal.Error() == "" {
		t.Fatal("Refusal")
	}
}
