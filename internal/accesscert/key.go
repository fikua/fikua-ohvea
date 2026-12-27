package accesscert

import (
	"crypto"
	"encoding/base64"

	joseCert "github.com/lestrrat-go/jwx/v3/cert"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
)

// Key is the OID4VP Verifier's Request Object (JAR, RFC 9101)
// signing key: a crypto.Signer plus the certificate chain that goes into the
// JWS x5c header. In a deployment it is the private key of the relying
// party's own wallet-relying-party access certificate, loaded by
// Load.
//
// The Go counterpart of the Java verifier's crypto.SigningKey interface
// (kid()/x5cChain()/signJwt()), narrowed to what the OID4VP Verifier
// actually needs.
//
// Deliberately a separate type from SigningKey above. The distinction is who
// checks the signature: SigningKey signs ID Tokens that a Relying Party
// verifies against a JWK Set we publish ourselves, so a plain local key is
// enough trust. This key signs Authorization Requests a *wallet* checks
// before releasing a holder's attributes, against the access certificate's
// SAN and its chain to a trust anchor listed in the LoTE of access
// certificate providers.
type Key struct {
	kid      string
	signer   crypto.Signer
	x5cChain [][]byte // leaf-first DER, trust anchor excluded (HAIP §6.1.1)
}

// NewKey builds a Key from signer and its
// leaf-first DER certificate chain (which must exclude the trust anchor,
// per HAIP §6.1.1). The kid is the RFC 7638
// SHA-256 thumbprint of the public key, never a random value, so the same
// credential always presents the same kid across restarts.
func NewKey(signer crypto.Signer, certChainDER [][]byte) (*Key, error) {
	pub, err := jwk.Import(signer.Public())
	if err != nil {
		return nil, err
	}
	thumbprint, err := pub.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, err
	}
	return &Key{
		kid:      base64.RawURLEncoding.EncodeToString(thumbprint),
		signer:   signer,
		x5cChain: certChainDER,
	}, nil
}

// KID returns the key's id — the RFC 7638 SHA-256 JWK thumbprint.
func (k *Key) KID() string {
	return k.kid
}

// Signer returns the crypto.Signer backing this key, for jws.Sign /
// jwt.Sign's WithKey option.
func (k *Key) Signer() crypto.Signer {
	return k.signer
}

// Algorithm is the JWS algorithm Request Objects are signed with. HAIP
// fixes this at ES256, like every other signature in this ecosystem.
func (k *Key) Algorithm() jwa.SignatureAlgorithm {
	return jwa.ES256()
}

// LeafDER returns the signing certificate's raw DER bytes, or nil if this
// key has no certificate. The OID4VP `x509_hash:` client identifier prefix
// is base64url(SHA-256(this)) — see verifier.Service.
func (k *Key) LeafDER() []byte {
	if len(k.x5cChain) == 0 {
		return nil
	}
	return k.x5cChain[0]
}

// X5CChain returns the leaf-first DER certificate chain (trust anchor
// excluded) backing this key, or nil if it has none.
func (k *Key) X5CChain() [][]byte {
	return k.x5cChain
}

// JOSEX5CChain builds this key's chain in the JOSE x5c wire format
// (base64-encoded DER per entry), ready for a jws protected header.
// Returns nil when the key carries no certificate.
func (k *Key) JOSEX5CChain() (*joseCert.Chain, error) {
	if len(k.x5cChain) == 0 {
		return nil, nil
	}
	var chain joseCert.Chain
	for _, der := range k.x5cChain {
		// cert.Chain.Add expects PEM or a base64-encoded DER string (the
		// JOSE x5c wire format), so raw DER must be encoded first.
		if err := chain.AddString(base64.StdEncoding.EncodeToString(der)); err != nil {
			return nil, err
		}
	}
	return &chain, nil
}

// SignCompact signs payload as a compact JWS of type typ, with the chain of the
// certificate in x5c.
func (k *Key) SignCompact(typ string, payload []byte) (string, error) {
	headers := jws.NewHeaders()
	chain, err := k.JOSEX5CChain()
	if err != nil {
		return "", err
	}
	for name, value := range map[string]any{jws.TypeKey: typ, jws.KeyIDKey: k.kid, jws.X509CertChainKey: chain} {
		if err := headers.Set(name, value); err != nil {
			return "", err
		}
	}
	signed, err := jws.Sign(payload, jws.WithKey(k.Algorithm(), k.signer, jws.WithProtectedHeaders(headers)))
	return string(signed), err
}
