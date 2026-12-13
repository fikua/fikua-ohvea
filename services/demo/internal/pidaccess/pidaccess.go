// Package pidaccess is the use case "Access with the PID": a person signs in
// to a service by presenting the PID from their EUDI Wallet, with no
// password. The demo's client of the realm ohvea sends the browser straight
// to the identity provider eudi-wallet (the relying party's OpenID Connect
// bridge), which shows the QR code; the wallet presents the PID and the
// session keeps only the claims the case shows.
package pidaccess

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/fikua/fikua-ohvea/internal/platform/oidcsession"
	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/services/demo/internal/usecase"
)

const (
	// ID is the case's id and path segment.
	ID = "pid-access"
	// IdentityProvider is the alias of the wallet login at the realm.
	IdentityProvider = "eudi-wallet"
	// CookieName is the case's session cookie.
	CookieName = "__Host-ohvea-demo-pid-access"
	// operation is the business operation of a sign-in (OBS-09).
	operation = "pid_access.sign_in"
)

// Claims are the PID claims the case shows, and the only ones it keeps
// (data minimisation): the realm maps them from the bridge's ID token.
var Claims = []string{"given_name", "family_name", "birthdate"}

// Case is the use case.
type Case struct {
	sessions *oidcsession.Service
	ops      *telemetry.Operations
}

var _ usecase.Case = (*Case)(nil)

// New builds the case.
func New(env usecase.Env) (*Case, error) {
	c := &Case{ops: telemetry.NewOperations()}
	verifier := oidcsession.IDTokenVerifier{Issuer: env.Config.OIDC.Issuer, ClientID: env.Config.OIDC.ClientID, Keys: env.Keys}
	sessions, err := oidcsession.New(oidcsession.Config{
		Issuer:       env.Config.OIDC.Issuer,
		TokenURL:     env.Config.OIDC.TokenURL,
		ClientID:     env.Config.OIDC.ClientID,
		ClientSecret: env.Config.OIDC.ClientSecret,
		AuthParams:   url.Values{"kc_idp_hint": {IdentityProvider}},
		CallbackURL:  env.CallbackURL(ID),
		FrontURL:     env.Config.FrontURL,
		CookieName:   CookieName,
		Key:          env.Config.SessionKey,
		HTTPClient:   env.HTTPClient,
		Accept: func(ctx context.Context, t oidcsession.Tokens) (oidcsession.Identity, error) {
			id, err := accept(ctx, verifier, t)
			if t.Nonce != "" { // a sign-in, not a renewal
				c.ops.Record(ctx, operation, err, classify)
			}
			return id, err
		},
	})
	if err != nil {
		return nil, err
	}
	c.sessions = sessions
	return c, nil
}

// ID is the case's id.
func (c *Case) ID() string { return ID }

// Routes registers the case's sign-in under /cases/pid-access/auth. Its
// session endpoint is what the portal shows: the claims of the PID.
func (c *Case) Routes(mux *http.ServeMux) {
	c.sessions.Routes(mux, usecase.Prefix(ID)+"/auth")
}

// errWalletRequired: the sign-in did not come through the wallet (for
// example a password of the realm). The case is about the PID.
var errWalletRequired = &oidcsession.Refusal{Reason: "wallet_required"}

func accept(ctx context.Context, verifier oidcsession.IDTokenVerifier, t oidcsession.Tokens) (oidcsession.Identity, error) {
	tok, err := verifier.Verify(ctx, t.IDToken, t.Nonce)
	if err != nil {
		return oidcsession.Identity{}, err
	}
	var idp string
	if tok.Get("identity_provider", &idp) != nil || idp != IdentityProvider {
		return oidcsession.Identity{}, errWalletRequired
	}
	sub, _ := tok.Subject()
	claims := make(map[string]any, len(Claims))
	for _, name := range Claims {
		var v string
		if tok.Get(name, &v) == nil && v != "" {
			claims[name] = v
		}
	}
	name, _ := claims["given_name"].(string)
	if family, ok := claims["family_name"].(string); ok {
		name += " " + family
	}
	return oidcsession.Identity{Subject: sub, Name: name, Claims: claims}, nil
}

func classify(err error) (string, bool) {
	var refusal *oidcsession.Refusal
	if errors.As(err, &refusal) {
		return refusal.Reason, true
	}
	return "invalid_id_token", false
}
