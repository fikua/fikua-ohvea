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

// CheckWalletProvider tells whether chain (leaf first) belongs to a trusted
// Wallet Provider. The error is trust.ErrNotTrusted when it does not, and
// another one when that cannot be known now.
type CheckWalletProvider func(ctx context.Context, chain []*x509.Certificate) error

// ClientAttestationValidator validates a Wallet Instance Attestation (WIA)
// JWT + its Proof-of-Possession (PoP) JWT, per ATCA draft-07, returning
// the attested client_id.
type ClientAttestationValidator struct {
	checkProvider CheckWalletProvider
	// expectedAudience is this authorization server's own identifier
	// (baseURL). Per ATCA draft-07 §5.2, the PoP JWT's `aud` claim MUST
	// equal it — a PoP minted for a different server must be rejected.
	expectedAudience string
}

// NewClientAttestationValidator builds a validator that accepts the WIAs of
// the Wallet Providers checkProvider trusts. expectedAudience is this
// authorization server's own identifier, checked against every PoP
// JWT's `aud` claim.
func NewClientAttestationValidator(checkProvider CheckWalletProvider, expectedAudience string) *ClientAttestationValidator {
	return &ClientAttestationValidator{checkProvider: checkProvider, expectedAudience: expectedAudience}
}

// ValidateHeaders validates client attestation carried in the
// OAuth-Client-Attestation / OAuth-Client-Attestation-PoP headers.
// Returns ("", nil) if both are absent (not an error by itself — the
// caller decides whether attestation was required).
func (v *ClientAttestationValidator) ValidateHeaders(ctx context.Context, wiaJWT, popJWT string) (string, error) {
	if wiaJWT == "" && popJWT == "" {
		return "", nil
	}
	if wiaJWT == "" {
		return "", Unauthorized(InvalidClient, "Missing OAuth-Client-Attestation header")
	}
	if popJWT == "" {
		return "", Unauthorized(InvalidClient, "Missing OAuth-Client-Attestation-PoP header")
	}
	return v.validateWiaAndPop(ctx, wiaJWT, popJWT)
}

// ValidateForm validates client attestation carried in the
// client_assertion_type/client_assertion form parameters
// ("<WIA>~<PoP>"). Returns ("", nil) if both are absent.
func (v *ClientAttestationValidator) ValidateForm(ctx context.Context, assertionType, assertion string) (string, error) {
	if assertionType == "" && assertion == "" {
		return "", nil
	}
	if assertionType != ClientAssertionType {
		return "", Unauthorized(InvalidClient, "Unsupported client_assertion_type: "+assertionType)
	}
	if assertion == "" {
		return "", Unauthorized(InvalidClient, "Missing client_assertion")
	}
	parts := strings.Split(assertion, "~")
	if len(parts) != 2 {
		return "", Unauthorized(InvalidClient, "client_assertion must contain WIA~PoP (two JWTs separated by ~)")
	}
	return v.validateWiaAndPop(ctx, parts[0], parts[1])
}

// Resolve tries header-based attestation first, falling back to form
// params — matching the Java issuer's resolveClientAttestation
// precedence.
func (v *ClientAttestationValidator) Resolve(ctx context.Context, wiaHeader, popHeader, assertionType, assertion string) (string, error) {
	clientID, err := v.ValidateHeaders(ctx, wiaHeader, popHeader)
	if err != nil || clientID != "" {
		return clientID, err
	}
	return v.ValidateForm(ctx, assertionType, assertion)
}

func (v *ClientAttestationValidator) validateWiaAndPop(ctx context.Context, wiaJWTString, popJWTString string) (string, error) {
	wiaToken, err := v.validateWia(ctx, wiaJWTString)
	if err != nil {
		return "", err
	}
	cnfKey, err := v.resolveCnfKey(wiaToken, popJWTString)
	if err != nil {
		return "", err
	}
	if err := v.validatePoP(popJWTString, cnfKey); err != nil {
		return "", err
	}
	clientID, _ := wiaToken.Subject()
	return clientID, nil
}

// validateWia checks the WIA: its type, its signature by a trusted Wallet
// Provider, and its sub and exp, both required (ATCA).
func (v *ClientAttestationValidator) validateWia(ctx context.Context, wiaJWT string) (jwt.Token, error) {
	headers, err := attestationHeaders(wiaJWT, typeClientAttestation)
	if err != nil {
		return nil, err
	}
	chain, err := wiaChain(headers)
	if err != nil {
		return nil, err
	}
	key, ok := chain[0].PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, Unauthorized(InvalidClient, "Cannot verify WIA signature: leaf certificate is not an EC key")
	}
	token, err := jwt.Parse([]byte(wiaJWT), jwt.WithKey(jwa.ES256(), key), jwt.WithValidate(false))
	if err != nil {
		return nil, Unauthorized(InvalidClient, "Client Attestation JWT signature verification failed")
	}
	if err := v.checkProvider(ctx, chain); errors.Is(err, trust.ErrNotTrusted) {
		return nil, Unauthorized(InvalidClient, "WIA is not issued by a trusted Wallet Provider")
	} else if err != nil {
		slog.ErrorContext(ctx, "wallet provider not checked", "error.type", "wallet_provider.list", "error", err)
		return nil, ServiceUnavailable(ServerError, "The trusted list of Wallet Providers is not available")
	}

	exp, hasExp := token.Expiration()
	if !hasExp {
		return nil, Unauthorized(InvalidClient, "Client Attestation JWT has no exp")
	}
	if time.Now().After(exp) {
		return nil, Unauthorized(InvalidClient, "Client Attestation JWT has expired")
	}
	if sub, _ := token.Subject(); sub == "" {
		return nil, Unauthorized(InvalidClient, "Client Attestation JWT has no sub")
	}
	return token, nil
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
