package accesstoken_test

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
)

// x509MarshalEC encodes priv as a PKCS#8 PEM, the format LoadAuthServerKey
// reads.
func x509MarshalEC(priv *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}
