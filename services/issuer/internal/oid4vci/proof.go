package oid4vci

import (
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

// proofIATWindow is the allowed clock skew for a proof JWT's iat claim
// (OID4VCI 1.0 Final §8.2.1.1), symmetric — past and future.
const proofIATWindow = 5 * time.Minute

// ProofJWT is a key proof whose header and claims are right, but whose signature
// is not checked yet: the key can be in its header or in a Key Attestation.
type ProofJWT struct {
	// KeyAttestation is the key_attestation header; empty without one.
	KeyAttestation string

	compact string
	key     jwk.Key // of the jwk header; nil without one
	nonce   string
}

// Nonce is the nonce claim; empty without one.
func (p ProofJWT) Nonce() string { return p.nonce }

// VerifyWithOwnKey checks the signature with the key of the jwk header, and
// returns that key.
func (p ProofJWT) VerifyWithOwnKey() (jwk.Key, error) {
	if p.key == nil {
		return nil, oauth2.BadRequest(oauth2.InvalidProof, "Only jwk key binding method is supported")
	}
	return p.key, p.VerifyWith(p.key)
}

// VerifyWith checks the signature with key.
func (p ProofJWT) VerifyWith(key jwk.Key) error {
	if _, err := jws.Verify([]byte(p.compact), jws.WithKey(jwa.ES256(), key)); err != nil {
		return oauth2.BadRequest(oauth2.InvalidProof, "Proof signature invalid")
	}
	return nil
}

// ReadProofJWT reads a wallet's key-proof JWT per OID4VCI 1.0 Appendix F.1.
// expectedIssuer is this issuer's base URL (aud). The caller has to verify it.
//
// The key reference is the jwk header, or the key_attestation one: x5c and kid
// alone are refused.
func ReadProofJWT(proofJWT string, expectedIssuer string) (ProofJWT, error) {
	msg, err := jws.Parse([]byte(proofJWT))
	if err != nil {
		return ProofJWT{}, oauth2.BadRequest(oauth2.InvalidProof, "Invalid proof: "+err.Error())
	}
	if len(msg.Signatures()) != 1 {
		return ProofJWT{}, oauth2.BadRequest(oauth2.InvalidProof, "Proof must have exactly one signature")
	}
	headers := msg.Signatures()[0].ProtectedHeaders()

	typ, _ := headers.Type()
	if typ != "openid4vci-proof+jwt" {
		return ProofJWT{}, oauth2.BadRequest(oauth2.InvalidProof, "Proof typ must be openid4vci-proof+jwt")
	}

	alg, _ := headers.Algorithm()
	if alg != jwa.ES256() {
		return ProofJWT{}, oauth2.BadRequest(oauth2.InvalidProof, "Proof must use ES256")
	}

	out := ProofJWT{compact: proofJWT}
	if headers.Has("key_attestation") {
		if err := headers.Get("key_attestation", &out.KeyAttestation); err != nil || out.KeyAttestation == "" {
			return ProofJWT{}, oauth2.BadRequest(oauth2.InvalidProof, "Proof key_attestation must be a JWT")
		}
	}
	walletJWK, hasJWK := headers.JWK()
	_, hasX5C := headers.X509CertChain()
	_, hasKID := headers.KeyID()
	keyRefs := 0
	for _, has := range []bool{hasJWK, hasX5C, hasKID} {
		if has {
			keyRefs++
		}
	}
	switch {
	case keyRefs == 0 && out.KeyAttestation == "":
		return ProofJWT{}, oauth2.BadRequest(oauth2.InvalidProof, "Proof must contain exactly one of jwk, x5c, or kid header parameters")
	case keyRefs > 1:
		return ProofJWT{}, oauth2.BadRequest(oauth2.InvalidProof, "Proof must contain exactly one of jwk, x5c, or kid — multiple key references found")
	case !hasJWK && out.KeyAttestation == "":
		return ProofJWT{}, oauth2.BadRequest(oauth2.InvalidProof, "Only jwk key binding method is supported")
	}
	if hasJWK {
		out.key = walletJWK
	}

	token, err := jwt.Parse([]byte(proofJWT), jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil {
		return ProofJWT{}, oauth2.BadRequest(oauth2.InvalidProof, "Proof claims cannot be read")
	}

	aud, _ := token.Audience()
	if !contains(aud, expectedIssuer) {
		return ProofJWT{}, oauth2.BadRequest(oauth2.InvalidProof, "Proof aud must be the credential issuer")
	}

	iat, hasIAT := token.IssuedAt()
	if !hasIAT {
		return ProofJWT{}, oauth2.BadRequest(oauth2.InvalidProof, "Proof must contain iat claim")
	}
	if skew := time.Since(iat); skew > proofIATWindow || skew < -proofIATWindow {
		return ProofJWT{}, oauth2.BadRequest(oauth2.InvalidProof, "Proof expired")
	}
	_ = token.Get("nonce", &out.nonce)
	return out, nil
}

func contains(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}
