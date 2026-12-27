// Package wscd keeps the private keys of the credentials of every wallet unit
// (the role of a remote WSCD) and signs with them.
//
// This one is software: it seals each key with a master key and gives it back
// to nobody. It is not a certified device, and the key attestations say so.
// A hardware module is another implementation of Device.
package wscd

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
)

// Device creates keys and signs with them. owner is the wallet unit: a key only
// works for the unit it was made for.
type Device interface {
	// Create returns a new P-256 key: its public half, and the sealed private one.
	Create(owner string) (public *ecdsa.PublicKey, sealed []byte, err error)
	// Sign returns the ES256 signature (r || s) of digest, a SHA-256 value. The
	// device never sees what the person signs: it can name the verifier.
	Sign(owner string, sealed, digest []byte) ([]byte, error)
}

// Software is a Device whose keys are sealed with AES-256-GCM.
type Software struct{ aead cipher.AEAD }

// NewSoftware uses master (32 bytes).
func NewSoftware(master []byte) (*Software, error) {
	if len(master) != 32 {
		return nil, errors.New("wscd: the master key must have 32 bytes")
	}
	block, err := aes.NewCipher(master)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Software{aead: aead}, nil
}

// ParseMaster reads the master key from base64. Empty: a new one, that is lost
// when the process ends.
func ParseMaster(encoded string) ([]byte, error) {
	if encoded == "" {
		key := make([]byte, 32)
		_, err := rand.Read(key)
		return key, err
	}
	return base64.StdEncoding.DecodeString(encoded)
}

// Create implements Device.
func (s *Software) Create(owner string) (*ecdsa.PublicKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return &key.PublicKey, s.aead.Seal(nonce, nonce, der, []byte(owner)), nil
}

// Sign implements Device.
func (s *Software) Sign(owner string, sealed, digest []byte) ([]byte, error) {
	if len(digest) != sha256.Size {
		return nil, errors.New("wscd: this is not a SHA-256 digest")
	}
	n := s.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("wscd: the sealed key is too short")
	}
	der, err := s.aead.Open(nil, sealed[:n], sealed[n:], []byte(owner))
	if err != nil {
		return nil, fmt.Errorf("wscd: this key does not open: %w", err)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	key, ok := parsed.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("wscd: this is not an EC key")
	}
	r, sig, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	sig.FillBytes(out[32:])
	return out, nil
}
