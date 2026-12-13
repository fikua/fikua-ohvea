// Package oidcsession is the backend part (BFF) of a frontend that signs
// people in with an OpenID Provider (Keycloak): OpenID Connect code flow
// with PKCE as a confidential client, and the session in an encrypted,
// HttpOnly cookie of the backend's own host. The frontend, a static site on
// another origin of the same site, calls the backend with that cookie; the
// browser never sees a token.
//
// Every request with the cookie must come from the frontend's origin
// (Origin header), on top of SameSite=Strict: other sites of the same
// registrable domain are the same site.
//
// What a token response means (an operator, a person who presented a PID)
// is the service's: Config.Accept checks it and returns the Identity the
// session keeps.
package oidcsession

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
)

const (
	// loginTTL is how long a person has to sign in at the provider.
	loginTTL = 10 * time.Minute
	// refreshMargin renews the access token this long before it expires.
	refreshMargin = 30 * time.Second
	// maxTokenResponse caps the token endpoint's answer.
	maxTokenResponse = 1 << 16
)

// Config is the confidential client and the frontend it serves.
type Config struct {
	// Issuer is the provider's URL (a Keycloak realm). The browser goes to
	// its authorization and logout endpoints.
	Issuer string
	// TokenURL is the provider's token endpoint as the service reaches it
	// (in a deployment, Keycloak on the internal network). Its revocation
	// endpoint is next to it.
	TokenURL     string
	ClientID     string
	ClientSecret string
	// Scope of the authorization request; "openid" when empty.
	Scope string
	// AuthParams are added to the authorization request (for example
	// kc_idp_hint, to go straight to one identity provider).
	AuthParams url.Values
	// CallbackURL is the service's <prefix>/callback, registered at the client.
	CallbackURL string
	// FrontURL is the frontend: where the browser goes back to, and the
	// only origin with a session.
	FrontURL string
	// CookieName names the session cookie; it starts with "__Host-". The
	// login cookie adds "-login".
	CookieName string
	// Key encrypts the cookies: 32 bytes.
	Key []byte
	// HTTPClient calls the token endpoint; nil means http.DefaultClient.
	HTTPClient *http.Client
	// Accept checks the tokens of a sign-in or a renewal and returns who
	// signed in. A *Refusal sends the browser back with its reason; any
	// other error is a failed sign-in.
	Accept func(ctx context.Context, t Tokens) (Identity, error)
}

// Tokens is a token response, for Accept.
type Tokens struct {
	AccessToken string
	IDToken     string
	// Nonce is the nonce the ID token must carry; empty after a renewal.
	Nonce string
}

// Identity is who signed in, as the session keeps it.
type Identity struct {
	Subject string         `json:"sub"`
	Name    string         `json:"name,omitempty"`
	Claims  map[string]any `json:"claims,omitempty"`
}

// Refusal is a valid sign-in the service does not accept; Reason goes back
// to the frontend as ?login_error=<Reason>.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return "oidcsession: refused: " + r.Reason }

// ErrNoSession: the request has no valid session.
var ErrNoSession = errors.New("oidcsession: no session")

// Session is a signed-in request's session.
type Session struct {
	Identity
	AccessToken string
}

// Service holds the sessions.
type Service struct {
	cfg    Config
	seal   *sealer
	client *http.Client
	front  string // the frontend's origin
	now    func() time.Time
}

// New builds a Service.
func New(cfg Config) (*Service, error) {
	seal, err := newSealer(cfg.Key)
	if err != nil {
		return nil, err
	}
	front, err := origin(cfg.FrontURL)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(cfg.CookieName, "__Host-") || cfg.Accept == nil {
		return nil, errors.New("oidcsession: a __Host- cookie name and Accept are required")
	}
	if cfg.Scope == "" {
		cfg.Scope = "openid"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	return &Service{cfg: cfg, seal: seal, client: client, front: front, now: time.Now}, nil
}

// FrontOrigin is the only origin allowed to call with the session cookie.
func (s *Service) FrontOrigin() string { return s.front }

// Routes registers the sign-in endpoints under prefix (for example "/auth").
func (s *Service) Routes(mux *http.ServeMux, prefix string) {
	mux.HandleFunc("GET "+prefix+"/login", s.login)
	mux.HandleFunc("GET "+prefix+"/callback", s.callback)
	mux.HandleFunc("GET "+prefix+"/session", s.session)
	mux.HandleFunc("POST "+prefix+"/logout", s.logout)
}

// state is the session cookie's content.
type state struct {
	AccessToken  string    `json:"at"`
	AccessUntil  time.Time `json:"ae"`
	RefreshToken string    `json:"rt"`
	Until        time.Time `json:"re"`
	Identity     Identity  `json:"id"`
}

// loginState is the login cookie's content, between /login and /callback.
type loginState struct {
	State    string    `json:"s"`
	Verifier string    `json:"v"`
	Nonce    string    `json:"n"`
	Return   string    `json:"r,omitempty"`
	Until    time.Time `json:"u"`
}

// Authenticate reads the session of a request from the frontend, renewing
// its access token when it is about to expire. It fails with ErrNoSession.
func (s *Service) Authenticate(w http.ResponseWriter, r *http.Request) (Session, error) {
	if r.Header.Get("Origin") != s.front {
		return Session{}, ErrNoSession
	}
	st, ok := s.readSession(r)
	if !ok {
		return Session{}, ErrNoSession
	}
	if s.now().Add(refreshMargin).After(st.AccessUntil) {
		renewed, err := s.refresh(r.Context(), st)
		if err != nil {
			clearCookie(w, s.cfg.CookieName)
			return Session{}, ErrNoSession
		}
		st = renewed
		if err := s.writeSession(w, st); err != nil {
			return Session{}, err
		}
	}
	return Session{Identity: st.Identity, AccessToken: st.AccessToken}, nil
}

func (s *Service) loginCookie() string { return s.cfg.CookieName + "-login" }

func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	ls := loginState{State: random(), Verifier: random(), Nonce: random(), Return: returnPath(r.URL.Query().Get("return")),
		Until: s.now().Add(loginTTL)}
	value, err := s.seal.seal(s.loginCookie(), ls)
	if err != nil {
		s.fail(w, r, "server_error", err)
		return
	}
	// Lax: the browser comes back from the provider with a top-level GET.
	http.SetCookie(w, &http.Cookie{Name: s.loginCookie(), Value: value, Path: "/", MaxAge: int(loginTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	challenge := sha256.Sum256([]byte(ls.Verifier))
	q := url.Values{
		"client_id":             {s.cfg.ClientID},
		"response_type":         {"code"},
		"scope":                 {s.cfg.Scope},
		"redirect_uri":          {s.cfg.CallbackURL},
		"state":                 {ls.State},
		"nonce":                 {ls.Nonce},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	for k, v := range s.cfg.AuthParams {
		q[k] = v
	}
	http.Redirect(w, r, s.cfg.Issuer+"/protocol/openid-connect/auth?"+q.Encode(), http.StatusFound)
}

func (s *Service) callback(w http.ResponseWriter, r *http.Request) {
	var ls loginState
	c, err := r.Cookie(s.loginCookie())
	clearCookie(w, s.loginCookie())
	if err != nil || s.seal.open(s.loginCookie(), c.Value, &ls) != nil || s.now().After(ls.Until) {
		s.back(w, r, "", "login_expired")
		return
	}
	q := r.URL.Query()
	if q.Get("state") != ls.State {
		s.back(w, r, "", "login_expired")
		return
	}
	if q.Get("error") != "" {
		s.back(w, r, ls.Return, "login_refused")
		return
	}
	st, tokens, err := s.exchange(r.Context(), url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {q.Get("code")},
		"redirect_uri":  {s.cfg.CallbackURL},
		"code_verifier": {ls.Verifier},
	})
	if err != nil {
		s.fail(w, r, "token_exchange", err)
		return
	}
	tokens.Nonce = ls.Nonce
	id, err := s.cfg.Accept(r.Context(), tokens)
	if err != nil {
		s.revoke(r.Context(), st.RefreshToken)
		var refusal *Refusal
		if errors.As(err, &refusal) {
			s.back(w, r, ls.Return, refusal.Reason)
			return
		}
		s.fail(w, r, "token_rejected", err)
		return
	}
	st.Identity = id
	if err := s.writeSession(w, st); err != nil {
		s.fail(w, r, "server_error", err)
		return
	}
	http.Redirect(w, r, s.cfg.FrontURL+ls.Return, http.StatusSeeOther)
}

// session tells the frontend who is signed in: 200 Identity, or 401.
func (s *Service) session(w http.ResponseWriter, r *http.Request) {
	sess, err := s.Authenticate(w, r)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no_session"})
		return
	}
	writeJSON(w, http.StatusOK, sess.Identity)
}

// logout ends the service's session and gives the frontend the URL that
// ends the one at the provider.
func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != s.front {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "no_session"})
		return
	}
	if st, ok := s.readSession(r); ok {
		s.revoke(r.Context(), st.RefreshToken)
	}
	clearCookie(w, s.cfg.CookieName)
	q := url.Values{"client_id": {s.cfg.ClientID}, "post_logout_redirect_uri": {s.cfg.FrontURL}}
	writeJSON(w, http.StatusOK, map[string]string{"logout_url": s.cfg.Issuer + "/protocol/openid-connect/logout?" + q.Encode()})
}

func (s *Service) refresh(ctx context.Context, st state) (state, error) {
	if s.now().After(st.Until) {
		return state{}, errors.New("oidcsession: session expired")
	}
	renewed, tokens, err := s.exchange(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {st.RefreshToken}})
	if err != nil {
		return state{}, err
	}
	id, err := s.cfg.Accept(ctx, tokens)
	if err != nil {
		s.revoke(ctx, renewed.RefreshToken)
		return state{}, err
	}
	renewed.Identity = id
	return renewed, nil
}

// tokenResponse is the part of the token response the session uses.
type tokenResponse struct {
	AccessToken      string `json:"access_token"`
	ExpiresIn        int    `json:"expires_in"`
	RefreshToken     string `json:"refresh_token"`
	RefreshExpiresIn int    `json:"refresh_expires_in"`
	IDToken          string `json:"id_token"`
}

func (s *Service) exchange(ctx context.Context, form url.Values) (state, Tokens, error) {
	resp, err := s.post(ctx, s.cfg.TokenURL, form)
	if err != nil {
		return state{}, Tokens{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponse))
	if err != nil {
		return state{}, Tokens{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return state{}, Tokens{}, fmt.Errorf("oidcsession: token endpoint: status %d", resp.StatusCode)
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" || tr.RefreshToken == "" {
		return state{}, Tokens{}, errors.New("oidcsession: token endpoint: no tokens")
	}
	now := s.now()
	return state{
		AccessToken:  tr.AccessToken,
		AccessUntil:  now.Add(time.Duration(tr.ExpiresIn) * time.Second),
		RefreshToken: tr.RefreshToken,
		Until:        now.Add(time.Duration(tr.RefreshExpiresIn) * time.Second),
	}, Tokens{AccessToken: tr.AccessToken, IDToken: tr.IDToken}, nil
}

// revoke ends the refresh token at the provider. Best effort: the cookie
// goes anyway.
func (s *Service) revoke(ctx context.Context, refreshToken string) {
	revokeURL := strings.TrimSuffix(s.cfg.TokenURL, "/token") + "/revoke"
	resp, err := s.post(ctx, revokeURL, url.Values{"token": {refreshToken}, "token_type_hint": {"refresh_token"}})
	if err != nil {
		slog.WarnContext(ctx, "refresh token not revoked", telemetry.ErrorAttrs("oidcsession.revoke", err)...)
		return
	}
	resp.Body.Close()
}

// post calls an endpoint of the provider as the confidential client
// (client_secret_basic).
func (s *Service) post(ctx context.Context, endpoint string, form url.Values) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(url.QueryEscape(s.cfg.ClientID), url.QueryEscape(s.cfg.ClientSecret))
	return s.client.Do(req)
}

func (s *Service) readSession(r *http.Request) (state, bool) {
	c, err := r.Cookie(s.cfg.CookieName)
	if err != nil {
		return state{}, false
	}
	var st state
	if s.seal.open(s.cfg.CookieName, c.Value, &st) != nil || s.now().After(st.Until) {
		return state{}, false
	}
	return st, true
}

func (s *Service) writeSession(w http.ResponseWriter, st state) error {
	value, err := s.seal.seal(s.cfg.CookieName, st)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: s.cfg.CookieName, Value: value, Path: "/",
		MaxAge: int(st.Until.Sub(s.now()).Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return nil
}

// back sends the browser to the frontend (at ret, a path) with the reason
// the sign-in stopped.
func (s *Service) back(w http.ResponseWriter, r *http.Request, ret, reason string) {
	target, _ := url.Parse(s.cfg.FrontURL + ret)
	q := target.Query()
	q.Set("login_error", reason)
	target.RawQuery = q.Encode()
	http.Redirect(w, r, target.String(), http.StatusSeeOther)
}

func (s *Service) fail(w http.ResponseWriter, r *http.Request, errorType string, err error) {
	slog.WarnContext(r.Context(), "sign-in failed", telemetry.ErrorAttrs("oidcsession."+errorType, err)...)
	s.back(w, r, "", "login_failed")
}

// returnPath keeps a return target only when it is a path of the frontend:
// it starts with one "/" (never "//", a host) and has no backslash.
func returnPath(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.ContainsAny(p, "\\\r\n") {
		return ""
	}
	return p
}

func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
}

// DisplayName reads `name` from an ID token for display only, without
// checking it. The token came straight from the token endpoint (OpenID
// Connect Core §3.1.3.7, 6); nothing is authorised with it.
func DisplayName(idToken string) string {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Name string `json:"name"`
	}
	_ = json.Unmarshal(payload, &claims)
	return claims.Name
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func origin(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("oidcsession: frontend URL %q is not absolute", raw)
	}
	return u.Scheme + "://" + u.Host, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
