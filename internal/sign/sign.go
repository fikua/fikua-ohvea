// Package sign signs the public answers of a service (the registrar, the
// attestation registry): compact JWS, ES256, with
// the certificate of the seal in x5c.
package sign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"time"

	joseCert "github.com/lestrrat-go/jwx/v3/cert"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
)

// oidOrganizationIdentifier is the organizationIdentifier attribute (EN 319 412-1).
var oidOrganizationIdentifier = asn1.ObjectIdentifier{2, 5, 4, 97}

// Seal is the key that signs the answers and its certificate.
type Seal struct {
	signer      crypto.Signer
	certificate *x509.Certificate
	headers     jws.Headers
	public      jwk.Key
}

// KID, Signer and X5CChain make a Seal a statuslist.Key.
func (s *Seal) KID() string {
	kid, _ := s.public.KeyID()
	return kid
}

// Signer returns the key.
func (s *Seal) Signer() crypto.Signer { return s.signer }

// X5CChain is the certificate of the seal.
func (s *Seal) X5CChain() [][]byte { return [][]byte{s.certificate.Raw} }

// Certificate of the seal.
func (s *Seal) Certificate() *x509.Certificate { return s.certificate }

// NewSeal pairs signer with its certificate. The certificate must name the
// owner of the service and hold the key of signer: a seal of another entity stops the
// service at start.
func NewSeal(signer crypto.Signer, certificate *x509.Certificate, name, identifier string) (*Seal, error) {
	pub, ok := certificate.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("sign: the certificate of the seal has no P-256 key")
	}
	if !pub.Equal(signer.Public()) {
		return nil, fmt.Errorf("sign: the certificate of the seal has another key")
	}
	if o := certificate.Subject.Organization; len(o) != 1 || o[0] != name {
		return nil, fmt.Errorf("sign: the seal is of %q, not of %q", o, name)
	}
	if id := OrganizationIdentifier(certificate); id != identifier {
		return nil, fmt.Errorf("sign: the seal has the organizationIdentifier %q, not %q", id, identifier)
	}

	key, err := jwk.Import(pub)
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	if err := jwk.AssignKeyID(key); err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	kid, _ := key.KeyID()
	var chain joseCert.Chain
	if err := chain.AddString(base64.StdEncoding.EncodeToString(certificate.Raw)); err != nil {
		return nil, fmt.Errorf("sign: x5c: %w", err)
	}
	for name, value := range map[string]any{
		jwk.AlgorithmKey:     jwa.ES256(),
		jwk.KeyUsageKey:      jwk.ForSignature,
		jwk.X509CertChainKey: &chain,
	} {
		if err := key.Set(name, value); err != nil {
			return nil, fmt.Errorf("sign: the public key: %w", err)
		}
	}
	headers := jws.NewHeaders()
	for name, value := range map[string]any{
		jws.TypeKey:          "JWT",
		jws.KeyIDKey:         kid,
		jws.X509CertChainKey: &chain,
	} {
		if err := headers.Set(name, value); err != nil {
			return nil, fmt.Errorf("sign: the header: %w", err)
		}
	}
	return &Seal{signer: signer, certificate: certificate, headers: headers, public: key}, nil
}

// Sign returns the compact JWS of payload.
func (s *Seal) Sign(payload []byte) ([]byte, error) {
	out, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), s.signer, jws.WithProtectedHeaders(s.headers)))
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return out, nil
}

// SignJAdES returns payload as a compact JAdES Baseline B signature (ETSI TS
// 119 182-1) of type typ, made at now.
func (s *Seal) SignJAdES(typ string, payload []byte, now time.Time) ([]byte, error) {
	headers, err := s.headers.Clone()
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	thumbprint := sha256.Sum256(s.certificate.Raw)
	for name, value := range map[string]any{
		jws.TypeKey:                   typ,
		jws.X509CertThumbprintS256Key: base64.RawURLEncoding.EncodeToString(thumbprint[:]),
		"iat":                         now.Unix(),
	} {
		if err := headers.Set(name, value); err != nil {
			return nil, fmt.Errorf("sign: the header: %w", err)
		}
	}
	out, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), s.signer, jws.WithProtectedHeaders(headers)))
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return out, nil
}

// JWKS is the JWK Set with the public key and its certificate.
func (s *Seal) JWKS() (jwk.Set, error) {
	set := jwk.NewSet()
	return set, set.AddKey(s.public)
}

// OrganizationIdentifier returns the registration identifier in the subject of c,
// empty when it has none.
func OrganizationIdentifier(c *x509.Certificate) string {
	for _, n := range c.Subject.Names {
		if n.Type.Equal(oidOrganizationIdentifier) {
			v, _ := n.Value.(string)
			return v
		}
	}
	return ""
}
