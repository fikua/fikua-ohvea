package oidcsession

import (
	"context"
	"errors"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/fikua/fikua-ohvea/internal/platform/jwks"
)

// IDTokenVerifier checks the ID tokens of one client (OpenID Connect Core
// §3.1.3.7): ES256 signature with the provider's keys, iss, aud, exp and,
// at sign-in, the nonce.
type IDTokenVerifier struct {
	Issuer   string
	ClientID string
	Keys     *jwks.Source
}

var errIDToken = errors.New("oidcsession: invalid ID token")

// Verify returns the checked token. An empty nonce (a renewal) is not checked.
func (v IDTokenVerifier) Verify(ctx context.Context, idToken, nonce string) (jwt.Token, error) {
	msg, err := jws.Parse([]byte(idToken))
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, errIDToken
	}
	headers := msg.Signatures()[0].ProtectedHeaders()
	alg, ok := headers.Algorithm()
	kid, hasKID := headers.KeyID()
	if !ok || alg != jwa.ES256() || !hasKID {
		return nil, errIDToken
	}
	key, err := v.Keys.Key(ctx, kid)
	if err != nil {
		return nil, err
	}
	tok, err := jwt.Parse([]byte(idToken), jwt.WithKey(jwa.ES256(), key), jwt.WithValidate(true),
		jwt.WithIssuer(v.Issuer), jwt.WithAudience(v.ClientID), jwt.WithAcceptableSkew(30*time.Second))
	if err != nil {
		return nil, errIDToken
	}
	if nonce != "" {
		var got string
		if tok.Get("nonce", &got) != nil || got != nonce {
			return nil, errIDToken
		}
	}
	return tok, nil
}
