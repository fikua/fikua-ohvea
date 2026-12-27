package accesscert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testHost = "verifier.example.test"

type leafOpts struct {
	dns      []string
	usage    x509.KeyUsage
	notAfter time.Time
}

func goodLeaf() leafOpts {
	return leafOpts{dns: []string{testHost}, usage: x509.KeyUsageDigitalSignature, notAfter: time.Now().Add(time.Hour)}
}

func pemCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// writeAccess writes a CA, a leaf (per o) and the key/chain files into a new
// directory, with the leaf's own key unless keyOverride is non-nil. It
// returns the directory and the CA certificate DER.
func writeAccess(t *testing.T, o leafOpts, keyOverride *ecdsa.PrivateKey, sec1 bool, withCA bool) (string, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustNoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Access CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	mustNoError(t, err)
	ca, err := x509.ParseCertificate(caDER)
	mustNoError(t, err)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustNoError(t, err)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "verifier"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: o.notAfter,
		DNSNames: o.dns, KeyUsage: o.usage,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	mustNoError(t, err)

	signKey := leafKey
	if keyOverride != nil {
		signKey = keyOverride
	}
	var keyPEM []byte
	if sec1 {
		der, err := x509.MarshalECPrivateKey(signKey)
		mustNoError(t, err)
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	} else {
		der, err := x509.MarshalPKCS8PrivateKey(signKey)
		mustNoError(t, err)
		keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	chain := pemCert(leafDER)
	if withCA {
		chain = append(chain, pemCert(caDER)...)
	}
	dir := t.TempDir()
	mustNoError(t, os.WriteFile(filepath.Join(dir, KeyFile), keyPEM, 0o600))
	mustNoError(t, os.WriteFile(filepath.Join(dir, CertFile), chain, 0o644))
	return dir, leafDER
}

func TestLoad(t *testing.T) {
	for _, sec1 := range []bool{false, true} {
		dir, leafDER := writeAccess(t, goodLeaf(), nil, sec1, true)
		key, err := Load(dir, "https://"+testHost+":8443/base")
		mustNoError(t, err)
		if string(key.LeafDER()) != string(leafDER) {
			t.Fatal("leaf is not the first certificate of the file")
		}
		if len(key.X5CChain()) != 2 {
			t.Fatalf("x5c has %d certificates, want the 2 of the file", len(key.X5CChain()))
		}
		if key.KID() == "" || key.Signer() == nil {
			t.Fatal("kid or signer missing")
		}
		if !Exists(dir) {
			t.Fatal("Exists = false")
		}
	}
}

func TestLoadLeafOnly(t *testing.T) {
	dir, _ := writeAccess(t, goodLeaf(), nil, false, false)
	key, err := Load(dir, "https://"+testHost)
	mustNoError(t, err)
	if len(key.X5CChain()) != 1 {
		t.Fatalf("x5c has %d certificates, want 1", len(key.X5CChain()))
	}
}

func TestLoadFailures(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mustNoError(t, err)
	expired := goodLeaf()
	expired.notAfter = time.Now().Add(-time.Minute)
	noSig := goodLeaf()
	noSig.usage = x509.KeyUsageKeyEncipherment
	otherSAN := goodLeaf()
	otherSAN.dns = []string{"other.example.test"}
	noSAN := goodLeaf()
	noSAN.dns = nil

	cases := []struct {
		name string
		opts leafOpts
		key  *ecdsa.PrivateKey
		url  string
		want string
	}{
		{"key mismatch", goodLeaf(), other, "https://" + testHost, "does not match"},
		{"expired", expired, nil, "https://" + testHost, "not valid now"},
		{"no digitalSignature", noSig, nil, "https://" + testHost, "digitalSignature"},
		{"SAN of another host", otherSAN, nil, "https://" + testHost, "no DNS SAN"},
		{"no SAN", noSAN, nil, "https://" + testHost, "no DNS SAN"},
		{"base URL without host", goodLeaf(), nil, "not-a-url", "no host"},
		{"invalid base URL", goodLeaf(), nil, "https://%zz", "invalid Verifier base URL"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir, _ := writeAccess(t, c.opts, c.key, false, false)
			_, err := Load(dir, c.url)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			}
		})
	}
}

func TestLoadBadFiles(t *testing.T) {
	good, _ := writeAccess(t, goodLeaf(), nil, false, false)
	write := func(dir, name, content string) {
		mustNoError(t, os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600))
	}
	copyDir := func() string {
		d := t.TempDir()
		for _, n := range []string{KeyFile, CertFile} {
			b, err := os.ReadFile(filepath.Join(good, n))
			mustNoError(t, err)
			write(d, n, string(b))
		}
		return d
	}
	url := "https://" + testHost

	empty := t.TempDir()
	if Exists(empty) {
		t.Fatal("Exists = true on an empty directory")
	}
	if _, err := Load(empty, url); err == nil {
		t.Fatal("missing key accepted")
	}

	d := copyDir()
	write(d, KeyFile, "not pem")
	if _, err := Load(d, url); err == nil || !strings.Contains(err.Error(), "no PEM block") {
		t.Fatalf("err = %v", err)
	}

	d = copyDir()
	write(d, KeyFile, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("junk")})))
	if _, err := Load(d, url); err == nil || !strings.Contains(err.Error(), "parsing") {
		t.Fatalf("err = %v", err)
	}

	d = copyDir()
	if err := os.Remove(filepath.Join(d, CertFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(d, url); err == nil || !strings.Contains(err.Error(), "reading") {
		t.Fatalf("err = %v", err)
	}

	d = copyDir()
	write(d, CertFile, "nothing")
	if _, err := Load(d, url); err == nil || !strings.Contains(err.Error(), "no CERTIFICATE") {
		t.Fatalf("err = %v", err)
	}

	d = copyDir()
	write(d, CertFile, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")})))
	if _, err := Load(d, url); err == nil || !strings.Contains(err.Error(), "parsing certificate") {
		t.Fatalf("err = %v", err)
	}
}

func mustNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
