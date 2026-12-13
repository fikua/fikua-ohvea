package operatorsession

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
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

	"github.com/fikua/fikua-ohvea/services/issuer/internal/operatorauth"
)

const (
	issuerURL   = "https://auth.example.test/realms/ohvea"
	audience    = "https://issuer.example.test"
	portalURL   = "https://portal.example.test"
	callbackURL = audience + "/operator/callback"
	clientID    = "ohvea-issuer-portal"
	secret      = "client-secret"
)

// keycloak is a fake realm: JWKS, token and revocation endpoints.
type keycloak struct {
	t         *testing.T
	key       jwk.Key
	server    *httptest.Server
	groups    []string
	challenge string // code_challenge the next code was issued for
	grants    []string
	revoked   atomic.Int32
	expiresIn int
}

func newKeycloak(t *testing.T) *keycloak {
	t.Helper()
	raw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, _ := jwk.Import(raw)
	_ = key.Set(jwk.KeyIDKey, "k1")
	kc := &keycloak{t: t, key: key, groups: []string{"issuer-operators"}, expiresIn: 300}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /certs", func(w http.ResponseWriter, _ *http.Request) {
		pub, _ := key.PublicKey()
		set := jwk.NewSet()
		_ = set.AddKey(pub)
		_ = json.NewEncoder(w).Encode(set)
	})
	mux.HandleFunc("POST /token", kc.token)
	mux.HandleFunc("POST /revoke", func(w http.ResponseWriter, r *http.Request) {
		if id, sec, _ := r.BasicAuth(); id == clientID && sec == secret {
			kc.revoked.Add(1)
		}
	})
	kc.server = httptest.NewServer(mux)
	t.Cleanup(kc.server.Close)
	return kc
}

func (kc *keycloak) token(w http.ResponseWriter, r *http.Request) {
	if id, sec, ok := r.BasicAuth(); !ok || id != clientID || sec != secret {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_ = r.ParseForm()
	grant := r.PostForm.Get("grant_type")
	kc.grants = append(kc.grants, grant)
	switch grant {
	case "authorization_code":
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if r.PostForm.Get("code") != "the-code" || base64.RawURLEncoding.EncodeToString(sum[:]) != kc.challenge ||
			r.PostForm.Get("redirect_uri") != callbackURL {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	case "refresh_token":
		if r.PostForm.Get("refresh_token") != "refresh-1" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": kc.accessToken(), "expires_in": kc.expiresIn,
		"refresh_token": "refresh-1", "refresh_expires_in": 1800,
		"id_token": "x." + base64.RawURLEncoding.EncodeToString([]byte(`{"name":"Laia Operadora"}`)) + ".y",
	})
}

func (kc *keycloak) accessToken() string {
	tok := jwt.New()
	now := time.Now()
	for k, v := range map[string]any{
		"iss": issuerURL, "aud": []string{audience}, "sub": "op-1", "typ": "Bearer",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "groups": kc.groups,
	} {
		_ = tok.Set(k, v)
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), kc.key))
	if err != nil {
		kc.t.Fatal(err)
	}
	return string(signed)
}

type fixture struct {
	kc  *keycloak
	svc *Service
	mux *http.ServeMux
	ran *operatorauth.Operator
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	kc := newKeycloak(t)
	guard := operatorauth.New(operatorauth.Config{Issuer: issuerURL, Audience: audience, Group: "issuer-operators", JWKSURL: kc.server.URL + "/certs"})
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	svc, err := New(Config{Issuer: issuerURL, TokenURL: kc.server.URL + "/token", ClientID: clientID, ClientSecret: secret,
		CallbackURL: callbackURL, PortalURL: portalURL, Key: key}, guard)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{kc: kc, svc: svc, mux: http.NewServeMux()}
	svc.Routes(f.mux)
	f.mux.HandleFunc("GET /oid4vci/v1/issuance", svc.Wrap(func(w http.ResponseWriter, r *http.Request) {
		op, _ := operatorauth.FromContext(r.Context())
		f.ran = &op
		w.WriteHeader(http.StatusNoContent)
	}))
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

func cookie(t *testing.T, rec *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("no cookie %s", name)
	return nil
}

// signIn runs /login and /callback and returns the session cookie.
func (f *fixture) signIn(t *testing.T) *http.Cookie {
	t.Helper()
	rec, loc := f.login(t)
	callback := httptest.NewRequest(http.MethodGet, "/operator/callback?code=the-code&state="+loc.Query().Get("state"), nil)
	rec = f.do(callback, cookie(t, rec, loginCookie))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != portalURL {
		t.Fatalf("callback = %d %s", rec.Code, rec.Header().Get("Location"))
	}
	return cookie(t, rec, sessionCookie)
}

func (f *fixture) login(t *testing.T) (*httptest.ResponseRecorder, *url.URL) {
	t.Helper()
	rec := f.do(httptest.NewRequest(http.MethodGet, "/operator/login", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("login = %d", rec.Code)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	q := loc.Query()
	if !strings.HasPrefix(loc.String(), issuerURL+"/protocol/openid-connect/auth?") || q.Get("client_id") != clientID ||
		q.Get("redirect_uri") != callbackURL || q.Get("code_challenge_method") != "S256" || q.Get("state") == "" {
		t.Fatalf("authorization request = %s", loc)
	}
	f.kc.challenge = q.Get("code_challenge")
	return rec, loc
}

func fromPortal(method, path string) *http.Request {
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("Origin", portalURL)
	return req
}

func TestSignInAndCallTheOperatorRoute(t *testing.T) {
	f := newFixture(t)
	session := f.signIn(t)
	if !session.HttpOnly || !session.Secure || session.SameSite != http.SameSiteStrictMode || session.Path != "/" {
		t.Fatalf("session cookie = %+v", session)
	}
	if len(session.Value) > 4000 {
		t.Fatalf("session cookie is %d bytes", len(session.Value))
	}
	rec := f.do(fromPortal(http.MethodGet, "/oid4vci/v1/issuance"), session)
	if rec.Code != http.StatusNoContent || f.ran == nil || f.ran.Subject != "op-1" {
		t.Fatalf("operator route = %d, operator %+v", rec.Code, f.ran)
	}
	rec = f.do(fromPortal(http.MethodGet, "/operator/session"), session)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Laia Operadora") {
		t.Fatalf("session = %d %s", rec.Code, rec.Body)
	}
}

func TestSessionOnlyFromThePortal(t *testing.T) {
	f := newFixture(t)
	session := f.signIn(t)
	for _, origin := range []string{"", "https://other.example.test"} {
		req := httptest.NewRequest(http.MethodGet, "/oid4vci/v1/issuance", nil)
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if rec := f.do(req, session); rec.Code != http.StatusUnauthorized || f.ran != nil {
			t.Fatalf("origin %q: %d", origin, rec.Code)
		}
	}
}

func TestNoOrForgedSession(t *testing.T) {
	f := newFixture(t)
	if rec := f.do(fromPortal(http.MethodGet, "/oid4vci/v1/issuance")); rec.Code != http.StatusUnauthorized {
		t.Fatalf("no cookie = %d", rec.Code)
	}
	forged := &http.Cookie{Name: sessionCookie, Value: base64.RawURLEncoding.EncodeToString(make([]byte, 64))}
	if rec := f.do(fromPortal(http.MethodGet, "/oid4vci/v1/issuance"), forged); rec.Code != http.StatusUnauthorized {
		t.Fatalf("forged cookie = %d", rec.Code)
	}
}

func TestAccessTokenRenewedBeforeItExpires(t *testing.T) {
	f := newFixture(t)
	f.kc.expiresIn = 10 // inside refreshMargin: the next call renews
	session := f.signIn(t)
	rec := f.do(fromPortal(http.MethodGet, "/oid4vci/v1/issuance"), session)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d", rec.Code)
	}
	if got := f.kc.grants; len(got) != 2 || got[1] != "refresh_token" {
		t.Fatalf("grants = %v", got)
	}
	cookie(t, rec, sessionCookie) // the renewed session is written back
}

func TestUserOutsideTheGroupIsNotSignedIn(t *testing.T) {
	f := newFixture(t)
	f.kc.groups = []string{"other"}
	rec, loc := f.login(t)
	callback := httptest.NewRequest(http.MethodGet, "/operator/callback?code=the-code&state="+loc.Query().Get("state"), nil)
	rec = f.do(callback, cookie(t, rec, loginCookie))
	if rec.Header().Get("Location") != portalURL+"?login_error=not_operator" || f.kc.revoked.Load() != 1 {
		t.Fatalf("callback = %s, revoked %d", rec.Header().Get("Location"), f.kc.revoked.Load())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookie && c.MaxAge >= 0 {
			t.Fatal("a session was written")
		}
	}
}

func TestCallbackRefusals(t *testing.T) {
	f := newFixture(t)
	rec, loc := f.login(t)
	login := cookie(t, rec, loginCookie)
	cases := map[string]struct {
		query   string
		cookies []*http.Cookie
		reason  string
	}{
		"no login cookie":   {"code=the-code&state=" + loc.Query().Get("state"), nil, "login_expired"},
		"other state":       {"code=the-code&state=forged", []*http.Cookie{login}, "login_expired"},
		"refused at login":  {"error=access_denied&state=" + loc.Query().Get("state"), []*http.Cookie{login}, "login_refused"},
		"code not accepted": {"code=other&state=" + loc.Query().Get("state"), []*http.Cookie{login}, "login_failed"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rec := f.do(httptest.NewRequest(http.MethodGet, "/operator/callback?"+tc.query, nil), tc.cookies...)
			if want := portalURL + "?login_error=" + tc.reason; rec.Header().Get("Location") != want {
				t.Fatalf("Location = %s, want %s", rec.Header().Get("Location"), want)
			}
		})
	}
}

func TestLoginExpires(t *testing.T) {
	f := newFixture(t)
	rec, loc := f.login(t)
	f.svc.now = func() time.Time { return time.Now().Add(loginTTL + time.Minute) }
	callback := httptest.NewRequest(http.MethodGet, "/operator/callback?code=the-code&state="+loc.Query().Get("state"), nil)
	rec = f.do(callback, cookie(t, rec, loginCookie))
	if rec.Header().Get("Location") != portalURL+"?login_error=login_expired" {
		t.Fatalf("Location = %s", rec.Header().Get("Location"))
	}
}

func TestLogout(t *testing.T) {
	f := newFixture(t)
	session := f.signIn(t)
	if rec := f.do(httptest.NewRequest(http.MethodPost, "/operator/logout", nil), session); rec.Code != http.StatusUnauthorized {
		t.Fatalf("logout without Origin = %d", rec.Code)
	}
	rec := f.do(fromPortal(http.MethodPost, "/operator/logout"), session)
	var body map[string]string
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != http.StatusOK || !strings.HasPrefix(body["logout_url"], issuerURL+"/protocol/openid-connect/logout?") ||
		!strings.Contains(body["logout_url"], url.QueryEscape(portalURL)) {
		t.Fatalf("logout = %d %v", rec.Code, body)
	}
	if cookie(t, rec, sessionCookie).MaxAge >= 0 || f.kc.revoked.Load() != 1 {
		t.Fatal("session not ended")
	}
}

func TestBearerTokenStillWorks(t *testing.T) {
	f := newFixture(t)
	req := httptest.NewRequest(http.MethodGet, "/oid4vci/v1/issuance", nil)
	req.Header.Set("Authorization", "Bearer "+f.kc.accessToken())
	if rec := f.do(req); rec.Code != http.StatusNoContent {
		t.Fatalf("bearer = %d", rec.Code)
	}
}

func TestNewRefusesBadConfig(t *testing.T) {
	if _, err := New(Config{Key: make([]byte, 16), PortalURL: portalURL}, nil); err == nil {
		t.Error("short key accepted")
	}
	if _, err := New(Config{Key: make([]byte, 32), PortalURL: "portal"}, nil); err == nil {
		t.Error("relative portal URL accepted")
	}
}
