// Package accesstoken verifies the RFC 9068 JWT access tokens minted by
// this issuer's own authorization server (internal/authserver).
//
// The token is a self-contained signed JWT: everything the credential
// endpoint needs (the issuance record id, the c_nonce, the DPoP key
// thumbprint it is bound to) travels inside it. Because the AS runs in the
// same process, verification uses the AS's public key and revocation
// denylist directly — no JWKS fetch, no polling.
package accesstoken

import (
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

// tokenType is the RFC 9068 §2.1 `typ` header every access token must
// carry. Checking it is what stops some other ES256 JWT the AS signs
// (were it ever to sign one) being replayed here as an access token.
const tokenType = "at+jwt"

// Claims is everything this issuer reads out of a verified access token.
type Claims struct {
	// IssuanceRecordID names the record IssueCredential builds the
	// credential from.
	IssuanceRecordID string
	// CNonce is the c_nonce bound at the token endpoint, which a
	// wallet's first proof JWT may use without calling the Nonce
	// Endpoint first.
	CNonce string
	// JKT is the RFC 7638 thumbprint of the DPoP key this token is
	// sender-constrained to (RFC 9449 §6.1's cnf.jkt) — the presented
	// DPoP proof's key must match it.
	JKT string
	// JTI identifies this token, for the revocation denylist.
	JTI string
}

// RevocationList tells whether an access token was revoked.
type RevocationList interface {
	IsRevoked(jti string) bool
}

// Verifier validates access tokens against the authorization server's
// public key set and revocation denylist.
type Verifier struct {
	issuer   string // expected `iss`: the AS's own identifier
	audience string // expected `aud`: this issuer's base URL
	keys     jwk.Set
	revoked  RevocationList
}

// New builds a Verifier. issuer is the authorization server's identifier
// (the expected `iss`), audience is this credential issuer's own base URL
// (the expected `aud`), keys is the AS's public JWK Set and revoked its
// denylist.
func New(issuer, audience string, keys jwk.Set, revoked RevocationList) *Verifier {
	return &Verifier{issuer: issuer, audience: audience, keys: keys, revoked: revoked}
}

// Verify parses and validates token, returning the claims this issuer
// needs. Every failure is reported as invalid_token: a client has no
// business learning which of the signature, audience, expiry or
// revocation checks rejected it.
func (v *Verifier) Verify(token string) (Claims, error) {
	// RFC 9068 §4 step 1: reject anything not typed as an access token
	// before spending a signature verification on it.
	if err := requireAccessTokenType(token); err != nil {
		return Claims{}, err
	}

	parsed, err := jwt.Parse([]byte(token),
		jwt.WithKeySet(v.keys),
		jwt.WithValidate(true),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
	)
	if err != nil {
		return Claims{}, oauth2.Unauthorized(oauth2.InvalidToken, "Invalid access token")
	}

	claims := Claims{}
	if jti, ok := parsed.JwtID(); ok {
		claims.JTI = jti
	}
	if claims.JTI == "" {
		// The denylist is keyed by jti; a token without one could never
		// be revoked, so accepting it would quietly void RFC 6749
		// §4.1.2's revocation requirement.
		return Claims{}, oauth2.Unauthorized(oauth2.InvalidToken, "Invalid access token")
	}

	if v.revoked.IsRevoked(claims.JTI) {
		return Claims{}, oauth2.Unauthorized(oauth2.InvalidToken, "Access token has been revoked")
	}

	_ = parsed.Get("issuance_record_id", &claims.IssuanceRecordID)
	_ = parsed.Get("c_nonce", &claims.CNonce)

	var cnf map[string]any
	if err := parsed.Get("cnf", &cnf); err != nil {
		return Claims{}, oauth2.Unauthorized(oauth2.InvalidToken, "Access token is not DPoP-bound")
	}
	claims.JKT, _ = cnf["jkt"].(string)
	if claims.JKT == "" {
		// This issuer is HAIP-only: every access token is
		// sender-constrained, so one arriving without a cnf.jkt is not a
		// bearer token to fall back on — it's a token that lost its
		// binding somewhere, and must be refused.
		return Claims{}, oauth2.Unauthorized(oauth2.InvalidToken, "Access token is not DPoP-bound")
	}

	return claims, nil
}

// requireAccessTokenType checks the JWS `typ` header without verifying
// the signature — cheap, and it lets an id_token or a proof JWT replayed
// here be rejected on shape alone.
func requireAccessTokenType(token string) error {
	msg, err := jws.Parse([]byte(token))
	if err != nil || len(msg.Signatures()) != 1 {
		return oauth2.Unauthorized(oauth2.InvalidToken, "Invalid access token")
	}
	typ, _ := msg.Signatures()[0].ProtectedHeaders().Type()
	// RFC 9068 §2.1 allows the media type with or without its
	// "application/" prefix.
	if typ != tokenType && typ != "application/"+tokenType {
		return oauth2.Unauthorized(oauth2.InvalidToken, "Access token typ must be at+jwt")
	}
	return nil
}
