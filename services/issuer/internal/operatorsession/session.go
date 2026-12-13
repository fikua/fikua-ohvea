// Package operatorsession is the backend of the issuer portal (BFF): it
// signs operators in with the realm ohvea (OpenID Connect code flow with
// PKCE, confidential client) and keeps their tokens in an encrypted,
// HttpOnly cookie. The portal, a static frontend on another origin of the
// same site, calls the operator routes with that cookie; the browser never
// sees a token.
//
// Every request with the cookie must come from the portal's origin (Origin
// header), on top of SameSite=Strict: other sites of fikua.com are the same
// site.
package operatorsession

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
	"github.com/fikua/fikua-ohvea/services/issuer/internal/operatorauth"
)

// Cookie names. The __Host- prefix makes the browser refuse them unless
// they are Secure, host-only and for path /.
const (
	sessionCookie = "__Host-ohvea-operator"
	loginCookie   = "__Host-ohvea-operator-login"
)

const (
	// loginTTL is how long a person has to sign in at Keycloak.
	loginTTL = 10 * time.Minute
	// refreshMargin renews the access token this long before it expires.
	refreshMargin = 30 * time.Second
	// maxTokenResponse caps the token endpoint's answer.
	maxTokenResponse = 1 << 16
)

// Config is the confidential client of the realm and the portal it serves.
type Config struct {
	// Issuer is the realm's URL. The browser goes to its authorization and
	// logout endpoints.
	Issuer string
	// TokenURL is the realm's token endpoint as the issuer reaches it (in
	// a deployment, Keycloak on the internal network). Its revocation
	// endpoint is next to it.
	TokenURL     string
	ClientID     string
	ClientSecret string
	// CallbackURL is this issuer's /operator/callback, registered at the client.
	CallbackURL string
	// PortalURL is where the portal is; the only origin with a session.
	PortalURL string
	// Key encrypts the cookies: 32 bytes.
	Key []byte
	// HTTPClient calls the token endpoint; nil means http.DefaultClient.
	HTTPClient *http.Client
}

// Service holds the operators' sessions.
type Service struct {
	cfg    Config
	guard  *operatorauth.Guard
	seal   *sealer
	client *http.Client
	portal string // the portal's origin
	now    func() time.Time
}

// New builds a Service. guard checks the access tokens it keeps.
func New(cfg Config, guard *operatorauth.Guard) (*Service, error) {
	seal, err := newSealer(cfg.Key)
	if err != nil {
		return nil, err
	}
	portal, err := origin(cfg.PortalURL)
	if err != nil {
		return nil, err
	}
	client := cfg.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	return &Service{cfg: cfg, guard: guard, seal: seal, client: client, portal: portal, now: time.Now}, nil
}

// PortalOrigin is the only origin allowed to call with the session cookie.
func (s *Service) PortalOrigin() string { return s.portal }

// Routes registers the sign-in endpoints.
func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /operator/login", s.login)
	mux.HandleFunc("GET /operator/callback", s.callback)
	mux.HandleFunc("GET /operator/session", s.session)
	mux.HandleFunc("POST /operator/logout", s.logout)
}

// Wrap lets a request reach next with an operator's Bearer token (checked
// by the guard) or with an operator's session from the portal.
func (s *Service) Wrap(next http.HandlerFunc) http.HandlerFunc {
	withToken := s.guard.Wrap(next)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			withToken(w, r)
			return
		}
		_, op, err := s.authenticate(w, r)
		if err != nil {
			operatorauth.Refuse(w, err)
			return
		}
		next(w, r.WithContext(operatorauth.NewContext(r.Context(), op)))
	}
}

// state is the session cookie's content.
type state struct {
	AccessToken  string    `json:"at"`
	AccessUntil  time.Time `json:"ae"`
	RefreshToken string    `json:"rt"`
	Until        time.Time `json:"re"`
	Name         string    `json:"n,omitempty"`
}

// loginState is the login cookie's content, between /login and /callback.
type loginState struct {
	State    string    `json:"s"`
	Verifier string    `json:"v"`
	Until    time.Time `json:"u"`
}

// authenticate reads the session, renews its access token when it is
// about to expire, and checks the token.
func (s *Service) authenticate(w http.ResponseWriter, r *http.Request) (state, operatorauth.Operator, error) {
	none := operatorauth.ErrNoCredentials
	if r.Header.Get("Origin") != s.portal {
		return state{}, operatorauth.Operator{}, none
	}
	st, ok := s.readSession(r)
	if !ok {
		return state{}, operatorauth.Operator{}, none
	}
	if s.now().Add(refreshMargin).After(st.AccessUntil) {
		renewed, err := s.refresh(r.Context(), st)
		if err != nil {
			clearCookie(w, sessionCookie)
			return state{}, operatorauth.Operator{}, none
		}
		st = renewed
		if err := s.writeSession(w, st); err != nil {
			return state{}, operatorauth.Operator{}, err
		}
	}
	op, err := s.guard.Verify(r.Context(), st.AccessToken)
	return st, op, err
}

func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	ls := loginState{State: random(), Verifier: random(), Until: s.now().Add(loginTTL)}
	value, err := s.seal.seal(loginCookie, ls)
	if err != nil {
		s.fail(w, r, "server_error", err)
		return
	}
	// Lax: the browser comes back from Keycloak with a top-level GET.
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Value: value, Path: "/", MaxAge: int(loginTTL.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	challenge := sha256.Sum256([]byte(ls.Verifier))
	q := url.Values{
		"client_id":             {s.cfg.ClientID},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"redirect_uri":          {s.cfg.CallbackURL},
		"state":                 {ls.State},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(challenge[:])},
		"code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, s.cfg.Issuer+"/protocol/openid-connect/auth?"+q.Encode(), http.StatusFound)
}

func (s *Service) callback(w http.ResponseWriter, r *http.Request) {
	var ls loginState
	c, err := r.Cookie(loginCookie)
	clearCookie(w, loginCookie)
	if err != nil || s.seal.open(loginCookie, c.Value, &ls) != nil || s.now().After(ls.Until) {
		s.back(w, r, "login_expired")
		return
	}
	q := r.URL.Query()
	if q.Get("state") != ls.State {
		s.back(w, r, "login_expired")
		return
	}
	if e := q.Get("error"); e != "" {
		s.back(w, r, "login_refused")
		return
	}
	st, err := s.exchange(r.Context(), url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {q.Get("code")},
		"redirect_uri":  {s.cfg.CallbackURL},
		"code_verifier": {ls.Verifier},
	})
	if err != nil {
		s.fail(w, r, "token_exchange", err)
		return
	}
	if _, err := s.guard.Verify(r.Context(), st.AccessToken); err != nil {
		s.revoke(r.Context(), st.RefreshToken)
		if operatorauth.IsNotOperator(err) {
			s.back(w, r, "not_operator")
			return
		}
		s.fail(w, r, "token_rejected", err)
		return
	}
	if err := s.writeSession(w, st); err != nil {
		s.fail(w, r, "server_error", err)
		return
	}
	http.Redirect(w, r, s.cfg.PortalURL, http.StatusSeeOther)
}

// session tells the portal who is signed in: 200 {"name"} or 401.
func (s *Service) session(w http.ResponseWriter, r *http.Request) {
	st, _, err := s.authenticate(w, r)
	if err != nil {
		operatorauth.Refuse(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"name": st.Name})
}

// logout ends the issuer's session and gives the portal the URL that ends
// the one at Keycloak.
func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Origin") != s.portal {
		operatorauth.Refuse(w, operatorauth.ErrNoCredentials)
		return
	}
	if st, ok := s.readSession(r); ok {
		s.revoke(r.Context(), st.RefreshToken)
	}
	clearCookie(w, sessionCookie)
	q := url.Values{"client_id": {s.cfg.ClientID}, "post_logout_redirect_uri": {s.cfg.PortalURL}}
	writeJSON(w, http.StatusOK, map[string]string{"logout_url": s.cfg.Issuer + "/protocol/openid-connect/logout?" + q.Encode()})
}

func (s *Service) refresh(ctx context.Context, st state) (state, error) {
	if s.now().After(st.Until) {
		return state{}, errors.New("operatorsession: session expired")
	}
	renewed, err := s.exchange(ctx, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {st.RefreshToken}})
	if err != nil {
		return state{}, err
	}
	if renewed.Name == "" {
		renewed.Name = st.Name
	}
	return renewed, nil
}

// tokenResponse is the part of Keycloak's token response the session keeps.
type tokenResponse struct {
	AccessToken      string `json:"access_token"`
	ExpiresIn        int    `json:"expires_in"`
	RefreshToken     string `json:"refresh_token"`
	RefreshExpiresIn int    `json:"refresh_expires_in"`
	IDToken          string `json:"id_token"`
}

func (s *Service) exchange(ctx context.Context, form url.Values) (state, error) {
	resp, err := s.post(ctx, s.cfg.TokenURL, form)
	if err != nil {
		return state{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponse))
	if err != nil {
		return state{}, err
	}
	if resp.StatusCode != http.StatusOK {
		return state{}, fmt.Errorf("operatorsession: token endpoint: status %d", resp.StatusCode)
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil || tr.AccessToken == "" || tr.RefreshToken == "" {
		return state{}, errors.New("operatorsession: token endpoint: no tokens")
	}
	now := s.now()
	return state{
		AccessToken:  tr.AccessToken,
		AccessUntil:  now.Add(time.Duration(tr.ExpiresIn) * time.Second),
		RefreshToken: tr.RefreshToken,
		Until:        now.Add(time.Duration(tr.RefreshExpiresIn) * time.Second),
		Name:         displayName(tr.IDToken),
	}, nil
}

// revoke ends the refresh token at Keycloak. Best effort: the cookie goes
// anyway.
func (s *Service) revoke(ctx context.Context, refreshToken string) {
	revokeURL := strings.TrimSuffix(s.cfg.TokenURL, "/token") + "/revoke"
	resp, err := s.post(ctx, revokeURL, url.Values{"token": {refreshToken}, "token_type_hint": {"refresh_token"}})
	if err != nil {
		slog.WarnContext(ctx, "operator refresh token not revoked", telemetry.ErrorAttrs("operatorsession.revoke", err)...)
		return
	}
	resp.Body.Close()
}

// post calls an endpoint of the realm as the confidential client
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
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return state{}, false
	}
	var st state
	if s.seal.open(sessionCookie, c.Value, &st) != nil || s.now().After(st.Until) {
		return state{}, false
	}
	return st, true
}

func (s *Service) writeSession(w http.ResponseWriter, st state) error {
	value, err := s.seal.seal(sessionCookie, st)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: value, Path: "/",
		MaxAge: int(st.Until.Sub(s.now()).Seconds()), Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	return nil
}

// back sends the browser to the portal with the reason the sign-in stopped.
func (s *Service) back(w http.ResponseWriter, r *http.Request, reason string) {
	http.Redirect(w, r, s.cfg.PortalURL+"?login_error="+reason, http.StatusSeeOther)
}

func (s *Service) fail(w http.ResponseWriter, r *http.Request, errorType string, err error) {
	slog.WarnContext(r.Context(), "operator sign-in failed", telemetry.ErrorAttrs("operatorsession."+errorType, err)...)
	s.back(w, r, "login_failed")
}

func clearCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, Secure: true, HttpOnly: true})
}

// displayName reads `name` from the ID token for display only. The token
// comes straight from the token endpoint (OpenID Connect Core §3.1.3.7, 6);
// nothing is authorised with it.
func displayName(idToken string) string {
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
		return "", fmt.Errorf("operatorsession: portal URL %q is not absolute", raw)
	}
	return u.Scheme + "://" + u.Host, nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
