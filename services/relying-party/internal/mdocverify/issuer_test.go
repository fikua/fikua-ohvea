package mdocverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

func encode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// issuerAuth is a COSE_Sign1 over a small MSO, and its certificate.
func issuerAuth(t *testing.T) (map[string]any, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "issuer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	protected := encode(t, map[int]any{1: -7})
	payload := encode(t, cbor.Tag{Number: 24, Content: encode(t, map[string]any{"version": "1.0"})})
	digest := sha256.Sum256(encode(t, []any{"Signature1", protected, []byte{}, payload}))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return map[string]any{"issuerAuth": []any{protected, map[any]any{int64(33): der}, payload, signature}}, cert
}

func TestTheIssuerOfAnMdocIsChecked(t *testing.T) {
	issuerSigned, cert := issuerAuth(t)

	mso, err := verifyIssuerAuthAndExtractMSO(issuerSigned, func(chain []*x509.Certificate) error {
		if len(chain) != 1 || !chain[0].Equal(cert) {
			t.Errorf("chain = %v", chain)
		}
		return nil
	})
	if err != nil || mso["version"] != "1.0" {
		t.Fatalf("trusted issuer: %v, %v", mso, err)
	}

	_, err = verifyIssuerAuthAndExtractMSO(issuerSigned, func([]*x509.Certificate) error { return errors.New("not in the list") })
	if err == nil || !strings.Contains(err.Error(), "not in the list") {
		t.Errorf("untrusted issuer: %v", err)
	}
}
