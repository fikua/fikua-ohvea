package sign

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"time"
)

// Dev is a signer for tests and local runs: a compact ES256 JWS with x5c and
// the sigT of JAdES in its protected header, made with a throw-away key whose
// self-signed certificate has the country and the organization of a scheme
// operator. It is not a qualified seal and nobody should trust it.
type Dev struct {
	Key         *ecdsa.PrivateKey
	Certificate *x509.Certificate
	Now         func() time.Time
}

// NewDev generates the key and the self-signed certificate.
func NewDev(country, organization string) (*Dev, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject: pkix.Name{
			Country:      []string{country},
			Organization: []string{organization},
			CommonName:   organization + " List Signer (DEV)",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Dev{Key: key, Certificate: cert, Now: time.Now}, nil
}

// SignJAdES returns a compact JWS of payload.
func (d *Dev) SignJAdES(_ context.Context, payload []byte) ([]byte, error) {
	header, err := json.Marshal(map[string]any{
		"alg":  "ES256",
		"x5c":  []string{base64.StdEncoding.EncodeToString(d.Certificate.Raw)},
		"sigT": d.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"crit": []string{"sigT"},
	})
	if err != nil {
		return nil, err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, d.Key, digest[:])
	if err != nil {
		return nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return []byte(fmt.Sprintf("%s.%s", signingInput, base64.RawURLEncoding.EncodeToString(sig))), nil
}
