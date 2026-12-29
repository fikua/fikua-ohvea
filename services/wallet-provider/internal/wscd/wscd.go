// Package wscd keeps the private keys of the credentials of every wallet unit
// (the role of a remote WSCD) and signs with them.
//
// In production it is a PKCS#11 token (package token). Software is for tests and
// local runs. None of them is a certified device, and the key attestations say so.
package wscd

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
)

// ErrNoKey: the unit has no such key.
var ErrNoKey = errors.New("wscd: the unit has no such key")

// Device creates keys and signs with them. owner is the wallet unit: a key only
// works for the unit it was made for.
type Device interface {
	// Create returns a new P-256 key: its public half, and the sealed private one.
	Create(owner string) (public *ecdsa.PublicKey, sealed []byte, err error)
	// Sign returns the ES256 signature (r || s) of digest, a SHA-256 value. The
	// device never sees what the person signs: it can name the verifier.
	// ErrNoKey: the key was destroyed.
	Sign(owner string, sealed, digest []byte) ([]byte, error)
	// Destroy ends a key of the unit for ever; with a nil sealed, all of them. A
	// key that is not there is not an error.
	Destroy(owner string, sealed []byte) error
}

// Software is a Device whose keys are sealed with AES-256-GCM.
type Software struct{ aead cipher.AEAD }

// NewSoftware makes a master key that ends with the process, and with it every
// key.
func NewSoftware() (*Software, error) {
	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		return nil, err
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

// Destroy implements Device. The sealed key is only where the caller keeps it.
func (s *Software) Destroy(string, []byte) error { return nil }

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
