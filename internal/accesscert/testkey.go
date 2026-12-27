package accesscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"time"
)

// tHelper is what NewTestKey needs of *testing.T. This file is not a _test.go
// one, so that the tests of other packages can call it.
type tHelper interface {
	Helper()
	Fatal(args ...any)
}

// NewTestKey is a key with a self-signed certificate, for tests only.
func NewTestKey(t tHelper) *Key {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-access"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewKey(private, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	return key
}
