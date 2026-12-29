package trust

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"slices"
	"testing"
	"time"
)

// The leaf names its CA; the CA, an anchor, names a root. The chain can bring a
// certificate with the name and the public key of the CA that the CA did not
// sign, and that names any authority.
func TestAuthorityKeyIDsAreThoseOfTheVerifiedPath(t *testing.T) {
	newKey := func() *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	issue := func(name string, public *ecdsa.PrivateKey, isCA bool, id string, parent *x509.Certificate, signer *ecdsa.PrivateKey) *x509.Certificate {
		template := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, SubjectKeyId: []byte(id),
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &public.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	named := func(name, id string) *x509.Certificate {
		return &x509.Certificate{Subject: pkix.Name{CommonName: name}, SubjectKeyId: []byte(id)}
	}
	rootKey, caKey, leafKey, attacker := newKey(), newKey(), newKey(), newKey()
	ca := issue("CA", caKey, true, "ca", named("Root", "root"), rootKey)
	leaf := issue("Issuer", leafKey, false, "leaf", ca, caKey)
	fake := issue("CA", caKey, true, "ca", named("Other", "other"), attacker)

	ids := func(anchor *x509.Certificate, chain ...*x509.Certificate) []string {
		var out []string
		for _, id := range (Provider{issuance: []*x509.Certificate{anchor}}).AuthorityKeyIDs(chain) {
			out = append(out, string(id))
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	for name, test := range map[string]struct{ got, want []string }{
		"the CA is the anchor":     {ids(ca, leaf), []string{"ca", "root"}},
		"with a made-up CA":        {ids(ca, leaf, fake), []string{"ca", "root"}},
		"the leaf is the anchor":   {ids(leaf, leaf, fake), []string{"ca"}},
		"an issuer of nobody here": {ids(ca, fake), nil},
	} {
		if !slices.Equal(test.got, test.want) {
			t.Errorf("%s: %q, want %q", name, test.got, test.want)
		}
	}
}
