package xades

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
)

func key(t *testing.T) (*ecdsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "signer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return private, cert
}

func signed(t *testing.T, private *ecdsa.PrivateKey, cert *x509.Certificate) []byte {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(`<List xmlns="urn:list" xmlns:x="urn:x" Id="l"><Name xml:lang="en">A &amp; B</Name><x:Entity b="2" a="1"/></List>`); err != nil {
		t.Fatal(err)
	}
	raw, err := Sign(doc.Root(), private, cert, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestSignAndVerify(t *testing.T) {
	private, cert := key(t)
	_, other := key(t)
	raw := signed(t, private, cert)
	root, err := Verify(raw, []*x509.Certificate{other, cert}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if root.Tag != "List" || root.SelectElement("Signature") != nil || root.SelectElement("Name").Text() != "A & B" {
		t.Errorf("document = %v", root)
	}
}

func TestVerifyRefuses(t *testing.T) {
	private, cert := key(t)
	_, other := key(t)
	raw := string(signed(t, private, cert))
	all := []*x509.Certificate{cert}
	change := func(old, new string) string {
		if !strings.Contains(raw, old) {
			t.Fatalf("%q is not in the document", old)
		}
		return strings.Replace(raw, old, new, 1)
	}
	signature := raw[strings.Index(raw, "<ds:Signature") : strings.Index(raw, "</ds:Signature>")+len("</ds:Signature>")]
	for name, tc := range map[string]struct {
		raw     string
		signers []*x509.Certificate
		now     time.Time
	}{
		"another signer":          {raw, []*x509.Certificate{other}, time.Now()},
		"no signer":               {raw, nil, time.Now()},
		"an expired signer":       {raw, all, time.Now().Add(2 * time.Hour)},
		"changed text":            {change("A &amp; B", "A &amp; C"), all, time.Now()},
		"another attribute":       {change(`a="1"`, `a="9"`), all, time.Now()},
		"changed signing time":    {change("<xades:SigningTime>2", "<xades:SigningTime>3"), all, time.Now()},
		"two signatures":          {change("</List>", signature+"</List>"), all, time.Now()},
		"wrapped in another root": {"<Evil>" + raw[strings.Index(raw, "<List"):] + "</Evil>", all, time.Now()},
		"no signature":            {change(signature, ""), all, time.Now()},
		"a document type":         {change("<List", `<!DOCTYPE List [<!ENTITY a "b">]><List`), all, time.Now()},
		"not XML":                 {"nothing", all, time.Now()},
		"another algorithm":       {change("ecdsa-sha256", "ecdsa-sha1"), all, time.Now()},
	} {
		if _, err := Verify([]byte(tc.raw), tc.signers, tc.now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The canonical form of another implementation (xmllint) is the same.
func TestCanonicalFormOfAnotherTool(t *testing.T) {
	xmllint, err := exec.LookPath("xmllint")
	if err != nil {
		t.Skip("no xmllint")
	}
	doc := etree.NewDocument()
	const source = `<l:List xmlns:l="urn:list" xmlns:x="urn:x" Id="l"><l:Name xml:lang="en">A &amp; B &#13;</l:Name><x:Entity b="2" a="&quot;1"/></l:List>`
	if err := doc.ReadFromString(source); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "a.xml")
	if err := os.WriteFile(file, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	want, err := exec.Command(xmllint, "--exc-c14n", file).Output()
	if err != nil {
		t.Skip("xmllint has no --exc-c14n")
	}
	got, err := canonical(doc.Root())
	if err != nil || !bytes.Equal(got, want) {
		t.Errorf("got  %s\nwant %s (%v)", got, want, err)
	}
}
