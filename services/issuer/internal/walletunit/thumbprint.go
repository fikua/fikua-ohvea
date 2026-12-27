package walletunit

import (
	"crypto"
	"encoding/base64"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

// Thumbprint is the RFC 7638 thumbprint of key.
func Thumbprint(key jwk.Key) (string, error) {
	sum, err := key.Thumbprint(crypto.SHA256)
	return base64.RawURLEncoding.EncodeToString(sum), err
}
