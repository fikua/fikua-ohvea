package sdjwt

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/validity"
)

// defaultValiditySeconds is 1 year, matching the Java issuer's
// SdJwtBuilder default.
const defaultValiditySeconds = 86400 * 365

// Builder builds an SD-JWT VC (dc+sd-jwt), mirroring the Java issuer's
// SdJwtBuilder fluent API and exact claim assembly order.
type Builder struct {
	issuerKey       *fikuacrypto.SigningKey
	vct             string
	issuer          string
	validitySeconds int64
	plainClaims     []claimEntry
	selectiveClaims []claimEntry
	objectClaims    []objectEntry
	holderKey       jwk.Key
	x5cChain        [][]byte
}

type claimEntry struct {
	name  string
	value any
}

// Member is one member of an object claim (ObjectClaim).
type Member struct {
	Name  string
	Value any // a string or a number
	// Selective makes the member a disclosure of its own, listed in the
	// object's _sd (SD-JWT §6.2, recursive disclosure); otherwise it stays
	// visible in the object.
	Selective bool
}

type objectEntry struct {
	name    string
	members []Member
}

// NewBuilder starts a Builder that signs with issuerKey.
func NewBuilder(issuerKey *fikuacrypto.SigningKey) *Builder {
	return &Builder{issuerKey: issuerKey, validitySeconds: defaultValiditySeconds}
}

func (b *Builder) VCT(vct string) *Builder          { b.vct = vct; return b }
func (b *Builder) Issuer(issuer string) *Builder    { b.issuer = issuer; return b }
func (b *Builder) HolderKey(key jwk.Key) *Builder   { b.holderKey = key; return b }
func (b *Builder) X5CChain(chain [][]byte) *Builder { b.x5cChain = chain; return b }

// PlainClaim adds an always-visible top-level claim.
func (b *Builder) PlainClaim(name string, value any) *Builder {
	b.plainClaims = append(b.plainClaims, claimEntry{name, value})
	return b
}

// SelectiveClaim adds a claim that becomes a selectively-disclosable SD-JWT
// disclosure. A []Member value is an object, and each element of a []string is
// a disclosure too, inside this one (RFC 9901 §4.2.6).
func (b *Builder) SelectiveClaim(name string, value any) *Builder {
	b.selectiveClaims = append(b.selectiveClaims, claimEntry{name, value})
	return b
}

// ObjectClaim adds a top-level object claim (for example address) whose members
// may each be selectively disclosable. When all of them are, the object is a
// disclosure too: a verifier does not learn that it exists.
func (b *Builder) ObjectClaim(name string, members []Member) *Builder {
	b.objectClaims = append(b.objectClaims, objectEntry{name, members})
	return b
}

// Validity sets how long the SD-JWT is valid (exp - iat).
func (b *Builder) Validity(d time.Duration) *Builder {
	b.validitySeconds = int64(d / time.Second)
	return b
}

// Build assembles and signs the SD-JWT, returning the combined
// "<jwt>~<disclosure>~...~" serialization (SD-JWT §4).
func (b *Builder) Build() (string, error) {
	if b.vct == "" {
		return "", fmt.Errorf("sdjwt: vct is required")
	}

	var made disclosures
	top := map[string]any{}
	for _, c := range b.selectiveClaims {
		if err := made.hide(top, c.name, c.value); err != nil {
			return "", err
		}
	}
	for _, o := range b.objectClaims {
		visible := false
		for _, m := range o.members {
			visible = visible || !m.Selective
		}
		obj, err := made.object(o.members)
		if err != nil {
			return "", err
		}
		// An object with a visible member has to be visible too.
		if visible {
			top[o.name] = obj
		} else if err := made.hide(top, o.name, obj); err != nil {
			return "", err
		}
	}
	sortDigests(top)

	from, until := validity.Period(time.Now(), time.Duration(b.validitySeconds)*time.Second)
	builder := jwt.NewBuilder().
		Issuer(b.issuer).
		IssuedAt(from).
		Expiration(until).
		Claim("vct", b.vct)
	if len(made) > 0 {
		builder = builder.Claim("_sd_alg", "sha-256")
	}
	for _, c := range b.plainClaims {
		builder = builder.Claim(c.name, c.value)
	}
	for name, value := range top {
		builder = builder.Claim(name, value)
	}
	if b.holderKey != nil {
		holderPublicJWK, err := b.holderKey.PublicKey()
		if err != nil {
			return "", fmt.Errorf("sdjwt: deriving holder public JWK: %w", err)
		}
		holderJWKMap, err := jwkToMap(holderPublicJWK)
		if err != nil {
			return "", fmt.Errorf("sdjwt: encoding holder JWK: %w", err)
		}
		builder = builder.Claim("cnf", map[string]any{"jwk": holderJWKMap})
	}

	token, err := builder.Build()
	if err != nil {
		return "", fmt.Errorf("sdjwt: building claims: %w", err)
	}

	headers := jws.NewHeaders()
	if err := headers.Set(jws.TypeKey, "dc+sd-jwt"); err != nil {
		return "", err
	}
	if err := headers.Set(jws.KeyIDKey, b.issuerKey.KID()); err != nil {
		return "", err
	}
	if len(b.x5cChain) > 0 {
		chain, err := fikuacrypto.BuildX5CChain(b.x5cChain)
		if err != nil {
			return "", err
		}
		if err := headers.Set(jws.X509CertChainKey, chain); err != nil {
			return "", err
		}
	}

	signed, err := jwt.Sign(token, jwt.WithKey(fikuacrypto.Algorithm, b.issuerKey.Signer(), jws.WithProtectedHeaders(headers)))
	if err != nil {
		return "", fmt.Errorf("sdjwt: signing: %w", err)
	}

	var sb strings.Builder
	sb.Write(signed)
	for _, d := range made {
		sb.WriteByte('~')
		sb.WriteString(d.Encoded)
	}
	sb.WriteByte('~')
	return sb.String(), nil
}

// jwkToMap round-trips a jwk.Key through JSON to get a plain map — this is
// exactly what ends up embedded as the SD-JWT's cnf.jwk claim (the wallet's
// raw public JWK JSON object), matching the Java issuer's
// holderKey.toPublicJWK().toJSONObject().
func jwkToMap(key jwk.Key) (map[string]any, error) {
	buf, err := json.Marshal(key)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(buf, &m); err != nil {
		return nil, err
	}
	return m, nil
}
