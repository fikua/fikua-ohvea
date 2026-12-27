package oauth2

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/fikua/fikua-ohvea/internal/trust"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
)

// Client attestation transport, per ATCA draft-07.
const (
	HeaderClientAttestation    = "OAuth-Client-Attestation"
	HeaderClientAttestationPoP = "OAuth-Client-Attestation-PoP"

	ClientAssertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-client-attestation"

	typeClientAttestation    = "oauth-client-attestation+jwt"
	typeClientAttestationPoP = "oauth-client-attestation-pop+jwt"
)

const clientAttestationIATWindow = 5 * time.Minute

// CheckWallet tells whether the wallet that a WIA describes, signed by chain
// (leaf first), can be a client: its Wallet Provider is trusted, and did not
// revoke it. The error wraps trust.ErrNotTrusted, walletunit.ErrRevoked or
// walletunit.ErrUnavailable in those cases (walletunit.Checker).
type CheckWallet func(ctx context.Context, chain []*x509.Certificate, wallet walletunit.Instance) error

// ClientAttestationValidator validates a Wallet Instance Attestation (WIA)
// JWT + its Proof-of-Possession (PoP) JWT, per ATCA draft-07, returning
// the attested wallet.
type ClientAttestationValidator struct {
	check CheckWallet
	// expectedAudience is this authorization server's own identifier
	// (baseURL). Per ATCA draft-07 §5.2, the PoP JWT's `aud` claim MUST
	// equal it — a PoP minted for a different server must be rejected.
	expectedAudience string
	jtis             *JTIStore
}

// NewClientAttestationValidator builds a validator that accepts the wallets
// that check accepts. expectedAudience is this authorization server's own
// identifier, checked against every PoP JWT's `aud` claim.
func NewClientAttestationValidator(check CheckWallet, expectedAudience string) *ClientAttestationValidator {
	return &ClientAttestationValidator{check: check, expectedAudience: expectedAudience, jtis: NewJTIStore()}
}

// ValidateHeaders validates client attestation carried in the
// OAuth-Client-Attestation / OAuth-Client-Attestation-PoP headers.
// Returns no wallet if both are absent (not an error by itself — the
// caller decides whether attestation was required).
func (v *ClientAttestationValidator) ValidateHeaders(ctx context.Context, wiaJWT, popJWT string) (walletunit.Instance, error) {
	if wiaJWT == "" && popJWT == "" {
		return walletunit.Instance{}, nil
	}
	if wiaJWT == "" {
		return walletunit.Instance{}, Unauthorized(InvalidClient, "Missing OAuth-Client-Attestation header")
	}
	if popJWT == "" {
		return walletunit.Instance{}, Unauthorized(InvalidClient, "Missing OAuth-Client-Attestation-PoP header")
	}
	return v.validateWiaAndPop(ctx, wiaJWT, popJWT)
}

// ValidateForm validates client attestation carried in the
// client_assertion_type/client_assertion form parameters
// ("<WIA>~<PoP>"). Returns no wallet if both are absent.
func (v *ClientAttestationValidator) ValidateForm(ctx context.Context, assertionType, assertion string) (walletunit.Instance, error) {
	if assertionType == "" && assertion == "" {
		return walletunit.Instance{}, nil
	}
	if assertionType != ClientAssertionType {
		return walletunit.Instance{}, Unauthorized(InvalidClient, "Unsupported client_assertion_type: "+assertionType)
	}
	if assertion == "" {
		return walletunit.Instance{}, Unauthorized(InvalidClient, "Missing client_assertion")
	}
	parts := strings.Split(assertion, "~")
	if len(parts) != 2 {
		return walletunit.Instance{}, Unauthorized(InvalidClient, "client_assertion must contain WIA~PoP (two JWTs separated by ~)")
	}
	return v.validateWiaAndPop(ctx, parts[0], parts[1])
}

// Resolve tries header-based attestation first, falling back to form
// params — matching the Java issuer's resolveClientAttestation
// precedence.
func (v *ClientAttestationValidator) Resolve(ctx context.Context, wiaHeader, popHeader, assertionType, assertion string) (walletunit.Instance, error) {
	wallet, err := v.ValidateHeaders(ctx, wiaHeader, popHeader)
	if err != nil || wallet.ClientID != "" {
		return wallet, err
	}
	return v.ValidateForm(ctx, assertionType, assertion)
}

func (v *ClientAttestationValidator) validateWiaAndPop(ctx context.Context, wiaJWT, popJWT string) (walletunit.Instance, error) {
	token, chain, err := verifyWIA(wiaJWT)
	if err != nil {
		return walletunit.Instance{}, err
	}
	key, err := v.resolveCnfKey(token, popJWT)
	if err != nil {
		return walletunit.Instance{}, err
	}
	if err := v.validatePoP(popJWT, key); err != nil {
		return walletunit.Instance{}, err
	}
	wallet, err := instanceOf(token, chain[0], key)
	if err != nil {
		return walletunit.Instance{}, err
	}
	// Last, because it asks other services: only for who has the key.
	if err := v.check(ctx, chain, wallet); err != nil {
		return walletunit.Instance{}, walletError(ctx, err)
	}
	return wallet, nil
}

// walletError is the answer to a wallet that is not accepted.
func walletError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, walletunit.ErrRevoked):
		return Unauthorized(InvalidClient, "The wallet provider revoked this wallet")
	case errors.Is(err, trust.ErrNotTrusted):
		return Unauthorized(InvalidClient, "WIA is not issued by a trusted Wallet Provider")
	case errors.Is(err, walletunit.ErrContent):
		return Unauthorized(InvalidClient, "Invalid client attestation: "+err.Error())
	}
	slog.ErrorContext(ctx, "wallet not checked", "error.type", "wallet_provider.check", "error.message", err.Error())
	return ServiceUnavailable(ServerError, "The wallet provider cannot be checked now")
}

// verifyWIA checks the type and the signature of the WIA, and its sub and exp,
// both required (ATCA).
func verifyWIA(wiaJWT string) (jwt.Token, []*x509.Certificate, error) {
	headers, err := attestationHeaders(wiaJWT, typeClientAttestation)
	if err != nil {
		return nil, nil, err
	}
	chain, err := wiaChain(headers)
	if err != nil {
		return nil, nil, err
	}
	key, ok := chain[0].PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, nil, Unauthorized(InvalidClient, "Cannot verify WIA signature: leaf certificate is not an EC key")
	}
	token, err := jwt.Parse([]byte(wiaJWT), jwt.WithKey(jwa.ES256(), key), jwt.WithValidate(false))
	if err != nil {
		return nil, nil, Unauthorized(InvalidClient, "Client Attestation JWT signature verification failed")
	}
	exp, hasExp := token.Expiration()
	if !hasExp {
		return nil, nil, Unauthorized(InvalidClient, "Client Attestation JWT has no exp")
	}
	if time.Now().After(exp) {
		return nil, nil, Unauthorized(InvalidClient, "Client Attestation JWT has expired")
	}
	if sub, _ := token.Subject(); sub == "" {
		return nil, nil, Unauthorized(InvalidClient, "Client Attestation JWT has no sub")
	}
	return token, chain, nil
}

// instanceOf reads what the WIA says of the wallet (TS3 §2.2.1).
func instanceOf(token jwt.Token, signer *x509.Certificate, key jwk.Key) (walletunit.Instance, error) {
	var out walletunit.Instance
	out.ClientID, _ = token.Subject()
	out.IssuedUntil, _ = token.Expiration()
	_ = token.Get("wallet_name", &out.Name)
	_ = token.Get("wallet_version", &out.Version)
	_ = token.Get("wallet_link", &out.Link)
	var err error
	if out.KeyThumbprint, err = walletunit.Thumbprint(key); err != nil {
		return out, Unauthorized(InvalidClient, "WIA cnf key cannot be used")
	}
	var status any
	if token.Has("client_status") {
		_ = token.Get("client_status", &status)
		raw, err := json.Marshal(status)
		if err == nil {
			out.Status, err = walletunit.ParseStatus(raw, signer)
		}
		if err != nil || out.Status == nil {
			return out, Unauthorized(InvalidClient, "WIA client_status cannot be used")
		}
	}
	return out, nil
}

// validatePoP checks the proof of possession of key, the key the WIA is
// bound to: its type, its signature, its aud and its iat, all required.
func (v *ClientAttestationValidator) validatePoP(popJWT string, key jwk.Key) error {
	if _, err := attestationHeaders(popJWT, typeClientAttestationPoP); err != nil {
		return err
	}
	token, err := jwt.Parse([]byte(popJWT), jwt.WithKey(jwa.ES256(), key), jwt.WithValidate(false))
	if err != nil {
		return Unauthorized(InvalidClient, "PoP signature verification failed")
	}
	if aud, _ := token.Audience(); !slices.Contains(aud, v.expectedAudience) {
		return Unauthorized(InvalidClientAttestation, "PoP JWT aud does not match this authorization server")
	}
	iat, hasIAT := token.IssuedAt()
	if !hasIAT {
		return Unauthorized(InvalidClient, "PoP JWT has no iat")
	}
	if skew := time.Since(iat); skew > clientAttestationIATWindow || skew < -clientAttestationIATWindow {
		return Unauthorized(InvalidClient, "PoP JWT expired (iat too old)")
	}
	if exp, hasExp := token.Expiration(); hasExp && time.Now().After(exp) {
		return Unauthorized(InvalidClient, "PoP JWT has expired")
	}
	// Used once: who sees a PoP cannot send it again (ATCA §5.2).
	jti, _ := token.JwtID()
	if jti == "" {
		return Unauthorized(InvalidClient, "PoP JWT has no jti")
	}
	if !v.jtis.Accept(jti) {
		return Unauthorized(InvalidClient, "PoP JWT was already used")
	}
	return nil
}

// attestationHeaders returns the protected headers of a compact JWS with one
// signature, whose typ must be typ: one kind of JWT is never taken for
// another (RFC 8725 §3.11).
func attestationHeaders(compact, typ string) (jws.Headers, error) {
	msg, err := jws.Parse([]byte(compact))
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, Unauthorized(InvalidClient, "Invalid client attestation: not a JWT with one signature")
	}
	headers := msg.Signatures()[0].ProtectedHeaders()
	if got, _ := headers.Type(); got != typ {
		return nil, Unauthorized(InvalidClient, "Invalid client attestation: typ must be "+typ)
	}
	return headers, nil
}

// wiaChain is the certificate chain (leaf first) of the WIA's signer. A
// header jwk alone proves nothing about who issued the WIA.
func wiaChain(headers jws.Headers) ([]*x509.Certificate, error) {
	x5c, ok := headers.X509CertChain()
	if !ok || x5c.Len() == 0 {
		return nil, Unauthorized(InvalidClient, "WIA must carry the x5c chain of its Wallet Provider")
	}
	chain := make([]*x509.Certificate, x5c.Len())
	for i := range chain {
		raw, _ := x5c.Get(i)
		der, err := base64.StdEncoding.DecodeString(string(raw))
		if err == nil {
			chain[i], err = x509.ParseCertificate(der)
		}
		if err != nil {
			return nil, Unauthorized(InvalidClient, "Invalid client attestation: malformed x5c certificate")
		}
	}
	return chain, nil
}

// resolveCnfKey resolves the PoP-binding public key declared in the WIA's
// cnf claim: either an embedded cnf.jwk, or a cnf.jkt (RFC 7638
// thumbprint) that the PoP JWT's own header jwk must match.
func (v *ClientAttestationValidator) resolveCnfKey(wiaToken jwt.Token, popJWTString string) (jwk.Key, error) {
	var cnf map[string]any
	if err := wiaToken.Get("cnf", &cnf); err != nil || cnf == nil {
		return nil, Unauthorized(InvalidClient, "WIA missing cnf key for PoP verification")
	}

	if rawJWK, ok := cnf["jwk"]; ok {
		jwkBytes, err := json.Marshal(rawJWK)
		if err != nil {
			return nil, Unauthorized(InvalidClient, "WIA missing cnf key for PoP verification")
		}
		key, err := jwk.ParseKey(jwkBytes)
		if err != nil {
			return nil, Unauthorized(InvalidClient, "WIA missing cnf key for PoP verification")
		}
		return key, nil
	}

	jkt, _ := cnf["jkt"].(string)
	if jkt == "" {
		return nil, Unauthorized(InvalidClient, "WIA missing cnf key for PoP verification")
	}

	popMsg, err := jws.Parse([]byte(popJWTString))
	if err != nil || len(popMsg.Signatures()) != 1 {
		return nil, Unauthorized(InvalidClient, "WIA missing cnf key for PoP verification")
	}
	popHeaderKey, hasJWK := popMsg.Signatures()[0].ProtectedHeaders().JWK()
	if !hasJWK {
		return nil, Unauthorized(InvalidClient, "PoP key thumbprint does not match WIA cnf.jkt")
	}
	thumbprint, err := DPoPThumbprint(popHeaderKey)
	if err != nil || thumbprint != jkt {
		return nil, Unauthorized(InvalidClient, "PoP key thumbprint does not match WIA cnf.jkt")
	}
	return popHeaderKey, nil
}
