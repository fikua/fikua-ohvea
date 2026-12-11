// Package sign signs the JSON of a LoTE as a compact JAdES (ETSI TS 119 182-1)
// Baseline B signature, and checks the signature it gets back.
package sign

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/fikua/fikua-ohvea/pkg/cscclient"
)

// Signer produces a compact JAdES Baseline B signature (a compact JWS whose
// payload is the signed document).
type Signer interface {
	SignJAdES(ctx context.Context, payload []byte) ([]byte, error)
}

// CSC signs through Fikua Sign (CSC v2 signDoc, format JAdES).
type CSC struct{ Client *cscclient.Client }

// SignJAdES asks Fikua Sign to sign payload with the configured credential.
func (c CSC) SignJAdES(ctx context.Context, payload []byte) ([]byte, error) {
	return c.Client.SignDoc(ctx, payload, cscclient.FormatJAdES)
}

// Verified is a signature that checked out.
type Verified struct {
	Payload []byte
	// Certificate is the first certificate of the x5c header, nil if absent.
	Certificate *x509.Certificate
}

// Verify checks a compact ES256 JWS against the public key of signer: the
// signature, the algorithm, and, when the header carries x5c, that its first
// certificate is signer. It returns the payload.
func Verify(jws []byte, signer *x509.Certificate) (Verified, error) {
	parts := strings.Split(strings.TrimSpace(string(jws)), ".")
	if len(parts) != 3 {
		return Verified{}, errors.New("sign: not a compact JWS")
	}
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Verified{}, fmt.Errorf("sign: header: %w", err)
	}
	var header struct {
		Alg string   `json:"alg"`
		X5C []string `json:"x5c"`
	}
	if err := json.Unmarshal(rawHeader, &header); err != nil {
		return Verified{}, fmt.Errorf("sign: header: %w", err)
	}
	if header.Alg != "ES256" {
		return Verified{}, fmt.Errorf("sign: algorithm %q, want ES256", header.Alg)
	}
	pub, ok := signer.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return Verified{}, errors.New("sign: the signer certificate has no ECDSA key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return Verified{}, errors.New("sign: bad ES256 signature encoding")
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r, s := new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return Verified{}, errors.New("sign: the signature does not verify with the signer certificate")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Verified{}, fmt.Errorf("sign: payload: %w", err)
	}
	v := Verified{Payload: payload}
	if len(header.X5C) > 0 {
		der, err := base64.StdEncoding.DecodeString(header.X5C[0])
		if err != nil {
			return Verified{}, fmt.Errorf("sign: x5c: %w", err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return Verified{}, fmt.Errorf("sign: x5c: %w", err)
		}
		if !cert.Equal(signer) {
			return Verified{}, errors.New("sign: the x5c certificate is not the signer certificate")
		}
		v.Certificate = cert
	}
	return v, nil
}
