// Package operatorsession makes the issuer the backend of the issuer portal
// (BFF): operators sign in with the realm ohvea through
// internal/platform/oidcsession, and the operator routes accept their
// session cookie, from the portal only, as well as a Bearer token.
package operatorsession

import (
	"context"
	"net/http"

	"github.com/fikua/fikua-ohvea/internal/platform/oidcsession"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/operatorauth"
)

// CookieName is the operators' session cookie.
const CookieName = "__Host-ohvea-operator"

// Config is the realm's confidential client and the portal it serves.
type Config struct {
	Issuer       string
	TokenURL     string
	ClientID     string
	ClientSecret string
	// CallbackURL is this issuer's /operator/callback.
	CallbackURL string
	// PortalURL is the issuer portal, the only origin with a session.
	PortalURL string
	// Key encrypts the cookies: 32 bytes.
	Key        []byte
	HTTPClient *http.Client
}

// Service holds the operators' sessions.
type Service struct {
	guard    *operatorauth.Guard
	sessions *oidcsession.Service
}

// New builds a Service. guard checks the access tokens: a sign-in is kept
// only for a member of the operators' group.
func New(cfg Config, guard *operatorauth.Guard) (*Service, error) {
	accept := func(ctx context.Context, t oidcsession.Tokens) (oidcsession.Identity, error) {
		op, err := guard.Verify(ctx, t.AccessToken)
		if operatorauth.IsNotOperator(err) {
			return oidcsession.Identity{}, &oidcsession.Refusal{Reason: "not_operator"}
		}
		if err != nil {
			return oidcsession.Identity{}, err
		}
		return oidcsession.Identity{Subject: op.Subject, Name: oidcsession.DisplayName(t.IDToken)}, nil
	}
	sessions, err := oidcsession.New(oidcsession.Config{
		Issuer: cfg.Issuer, TokenURL: cfg.TokenURL, ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret,
		CallbackURL: cfg.CallbackURL, FrontURL: cfg.PortalURL, CookieName: CookieName, Key: cfg.Key,
		HTTPClient: cfg.HTTPClient, Accept: accept,
	})
	if err != nil {
		return nil, err
	}
	return &Service{guard: guard, sessions: sessions}, nil
}

// PortalOrigin is the only origin allowed to call with the session cookie.
func (s *Service) PortalOrigin() string { return s.sessions.FrontOrigin() }

// Routes registers the sign-in endpoints under /operator.
func (s *Service) Routes(mux *http.ServeMux) { s.sessions.Routes(mux, "/operator") }

// Wrap lets a request reach next with an operator's Bearer token (checked
// by the guard) or with an operator's session from the portal.
func (s *Service) Wrap(next http.HandlerFunc) http.HandlerFunc {
	withToken := s.guard.Wrap(next)
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			withToken(w, r)
			return
		}
		sess, err := s.sessions.Authenticate(w, r)
		if err != nil {
			operatorauth.Refuse(w, operatorauth.ErrNoCredentials)
			return
		}
		next(w, r.WithContext(operatorauth.NewContext(r.Context(), operatorauth.Operator{Subject: sess.Subject})))
	}
}
