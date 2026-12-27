package statuslist

import (
	"crypto"
	"encoding/base64"
	"fmt"
	"time"

	joseCert "github.com/lestrrat-go/jwx/v3/cert"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

// Key signs a list (ES256), with its certificates, leaf first.
type Key interface {
	KID() string
	Signer() crypto.Signer
	X5CChain() [][]byte
}

// ttlSeconds and validitySeconds are deliberately short — unlike an
// issued credential's 1-year validity, a status list token's whole point
// is to be cheaply re-fetchable and current, so relying parties re-check
// often rather than trusting a long-lived cached copy.
const (
	ttlSeconds      = 3600 // §13.7 "ttl" claim: relying parties may cache this long
	validitySeconds = 86400
)

// Build assembles and signs a Status List Token JWT (§5.1) for entries,
// covering idx range [0,size), served at listURI (the token's "sub" claim).
// The key is the one that signs the credentials (§11.3).
func Build(entries map[int64]uint8, size int64, listURI string, key Key) (string, error) {
	return Sign(packBitstring(entries, size), listURI, key)
}

// Sign is Build for a list that is already packed, with Bits for each status.
func Sign(raw []byte, listURI string, key Key) (string, error) {
	lst, err := compressAndEncode(raw)
	if err != nil {
		return "", fmt.Errorf("statuslist: compressing bitstring: %w", err)
	}

	now := time.Now()
	token, err := jwt.NewBuilder().
		Subject(listURI).
		IssuedAt(now).
		Expiration(now.Add(validitySeconds*time.Second)).
		Claim("ttl", ttlSeconds).
		Claim("status_list", map[string]any{"bits": Bits, "lst": lst}).
		Build()
	if err != nil {
		return "", fmt.Errorf("statuslist: building claims: %w", err)
	}

	headers := jws.NewHeaders()
	if err := headers.Set(jws.TypeKey, "statuslist+jwt"); err != nil {
		return "", err
	}
	if err := headers.Set(jws.KeyIDKey, key.KID()); err != nil {
		return "", err
	}
	if chain := key.X5CChain(); len(chain) > 0 {
		var x5c joseCert.Chain
		for _, der := range chain {
			if err := x5c.AddString(base64.StdEncoding.EncodeToString(der)); err != nil {
				return "", err
			}
		}
		if err := headers.Set(jws.X509CertChainKey, &x5c); err != nil {
			return "", err
		}
	}

	signed, err := jwt.Sign(token, jwt.WithKey(jwa.ES256(), key.Signer(), jws.WithProtectedHeaders(headers)))
	if err != nil {
		return "", fmt.Errorf("statuslist: signing: %w", err)
	}
	return string(signed), nil
}
