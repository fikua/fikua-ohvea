package oidcserver

import (
	jose "github.com/go-jose/go-jose/v4"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/zitadel/oidc/v3/pkg/op"

	fikuacrypto "github.com/fikua/fikua-ohvea/services/relying-party/internal/crypto"
)

// signingKey adapts fikuacrypto.SigningKey — this service's local EC P-256
// key (idp-key.pem) — to op.SigningKey/op.Key, so ID Tokens minted
// through this bridge are signed by it and published on the JWK Set the
// bridge serves at its own discovery-advertised jwks_uri.
type signingKey struct{ k *fikuacrypto.SigningKey }

var _ op.SigningKey = signingKey{}
var _ op.Key = signingKey{}

func (s signingKey) SignatureAlgorithm() jose.SignatureAlgorithm { return jose.ES256 }
func (s signingKey) Key() any                                    { return s.k.Signer() }
func (s signingKey) ID() string                                  { return s.k.KID() }
func (s signingKey) Algorithm() jose.SignatureAlgorithm          { return jose.ES256 }
func (s signingKey) Use() string                                 { return "sig" }

// publicKey adapts the same fikuacrypto.SigningKey's public half for
// op.Storage.KeySet — the JWKS this OpenID Connect surface serves at its
// own discovery-advertised jwks_uri.
type publicKey struct{ k *fikuacrypto.SigningKey }

var _ op.Key = publicKey{}

func (p publicKey) ID() string                         { return p.k.KID() }
func (p publicKey) Algorithm() jose.SignatureAlgorithm { return jose.ES256 }
func (p publicKey) Use() string                        { return "sig" }
func (p publicKey) Key() any {
	var pub any
	_ = jwk.Export(p.k.PublicJWK(), &pub)
	return pub
}
