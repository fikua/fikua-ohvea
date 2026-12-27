// Package pidlogin identifies a person with their PID, through the OpenID
// Provider of the relying party (services/relying-party): the wallet presents
// the PID there, and this issuer gets the verified claims.
package pidlogin

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/residents"
)

const (
	loginTTL    = 10 * time.Minute
	maxAnswer   = 1 << 20
	maxPending  = 10_000
	clockLeeway = time.Minute
)

// Config is the OpenID Provider and this issuer as its client: a public one,
// with PKCE.
type Config struct {
	// Issuer is the OpenID Provider (https://…/oidc/v1).
	Issuer      string
	ClientID    string
	Scope       string // the credential scope that asks for the PID
	CallbackURL string
	HTTPClient  *http.Client
}

// Login starts and ends the logins.
type Login struct {
	cfg Config
	now func() time.Time

	mu      sync.Mutex
	pending map[string]pending // by state
}

type pending struct {
	session, nonce, verifier string
	expires                  time.Time
}

// New returns a Login.
func New(cfg Config) *Login {
	return &Login{cfg: cfg, now: time.Now, pending: map[string]pending{}}
}

// Start begins a login for session. The browser goes to redirect, and keeps
// state in a cookie: only it can finish.
func (l *Login) Start(session string) (redirect, state string, err error) {
	state = random()
	p := pending{session: session, nonce: random(), verifier: random(), expires: l.now().Add(loginTTL)}
	l.mu.Lock()
	for s, old := range l.pending {
		if !old.expires.After(l.now()) {
			delete(l.pending, s)
		}
	}
	full := len(l.pending) >= maxPending
	if !full {
		l.pending[state] = p
	}
	l.mu.Unlock()
	if full {
		return "", "", errors.New("pidlogin: too many logins at the same time")
	}
	challenge := sha256.Sum256([]byte(p.verifier))
	return l.cfg.Issuer + "/authorize?" + url.Values{
		"response_type": {"code"}, "client_id": {l.cfg.ClientID}, "redirect_uri": {l.cfg.CallbackURL},
		"scope": {"openid " + l.cfg.Scope}, "state": {state}, "nonce": {p.nonce},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}.Encode(), state, nil
}

func (l *Login) take(state, cookie string) (pending, bool) {
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(cookie)) != 1 {
		return pending{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	p, ok := l.pending[state]
	delete(l.pending, state)
	return p, ok && p.expires.After(l.now())
}

// ErrNotStarted is the answer for a login that this browser did not start, or
// that is over.
var ErrNotStarted = errors.New("pidlogin: this browser did not start this login, or it is over")

// Finish ends the login with the code of the callback. session is given also
// with an error, when the login is known.
func (l *Login) Finish(ctx context.Context, state, cookie, code string) (session string, person residents.Person, err error) {
	p, ok := l.take(state, cookie)
	if !ok {
		return "", residents.Person{}, ErrNotStarted
	}
	idToken, err := l.exchange(ctx, code, p.verifier)
	if err != nil {
		return p.session, residents.Person{}, err
	}
	person, err = l.verify(ctx, idToken, p.nonce)
	return p.session, person, err
}

func (l *Login) exchange(ctx context.Context, code, verifier string) (string, error) {
	form := url.Values{
		"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {verifier},
		"redirect_uri": {l.cfg.CallbackURL}, "client_id": {l.cfg.ClientID},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.cfg.Issuer+"/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	body, err := l.do(req)
	if err != nil {
		return "", err
	}
	var out struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.IDToken == "" {
		return "", errors.New("pidlogin: the token answer has no id_token")
	}
	return out.IDToken, nil
}

func (l *Login) verify(ctx context.Context, idToken, nonce string) (residents.Person, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.cfg.Issuer+"/keys", nil)
	if err != nil {
		return residents.Person{}, err
	}
	body, err := l.do(req)
	if err != nil {
		return residents.Person{}, err
	}
	keys, err := jwk.Parse(body)
	if err != nil {
		return residents.Person{}, fmt.Errorf("pidlogin: keys: %w", err)
	}
	token, err := jwt.Parse([]byte(idToken), jwt.WithKeySet(keys, jws.WithRequireKid(false)), jwt.WithValidate(true), jwt.WithIssuer(l.cfg.Issuer),
		jwt.WithAudience(l.cfg.ClientID), jwt.WithRequiredClaim(jwt.ExpirationKey), jwt.WithAcceptableSkew(clockLeeway),
		jwt.WithClaimValue("nonce", nonce))
	if err != nil {
		return residents.Person{}, fmt.Errorf("pidlogin: id_token: %w", err)
	}
	var out residents.Person
	for name, to := range map[string]*string{"given_name": &out.GivenName, "family_name": &out.FamilyName, "birthdate": &out.BirthDate} {
		if err := token.Get(name, to); err != nil || *to == "" {
			return residents.Person{}, fmt.Errorf("pidlogin: the PID did not give %s", name)
		}
	}
	return out, nil
}

func (l *Login) do(req *http.Request) ([]byte, error) {
	resp, err := l.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("pidlogin: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswer))
	if err != nil {
		return nil, fmt.Errorf("pidlogin: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("pidlogin: %s answered %d", req.URL.Path, resp.StatusCode)
	}
	return body, nil
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
