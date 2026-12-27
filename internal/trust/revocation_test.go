package trust

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// pki is a CA whose certificates and lists are served over http.
type pki struct {
	t     *testing.T
	url   string
	mu    sync.Mutex
	files map[string][]byte
	hits  map[string]int

	rootKey *ecdsa.PrivateKey // of the root of revokedCA
}

func newPKI(t *testing.T) *pki {
	p := &pki{t: t, files: map[string][]byte{}, hits: map[string]int{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.hits[r.URL.Path]++
		body, ok := p.files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(server.Close)
	p.url = server.URL
	return p
}

func (p *pki) serve(path string, body []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if body == nil {
		delete(p.files, path)
		return
	}
	p.files[path] = body
}

func (p *pki) count(path string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.hits[path]
}

// issue makes a certificate of parent (self-signed when nil) that names the
// list and the CA certificate at the given paths, if any.
func (p *pki) issue(name string, isCA bool, parent *identity, crlPath, caPath string, moreLists ...string) identity {
	p.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		p.t.Fatal(err)
	}
	return p.make(name, isCA, key, parent, crlPath, caPath, moreLists...)
}

// twin is another certificate with the name and the key of ca.
func (p *pki) twin(ca identity, parent *identity, crlPath string) identity {
	return p.make(ca.cert.Subject.CommonName, true, ca.key, parent, crlPath, crlPath)
}

// revokedCA is a leaf of an intermediate CA that the root, in the trusted
// list, revoked.
func (p *pki) revokedCA(before, after time.Time) (provider Provider, leaf, ca identity) {
	root := p.issue("root", true, nil, "", "")
	p.rootKey = root.key
	ca = p.issue("ca", true, &root, "/root.crl", "")
	leaf = p.issue("leaf", false, &ca, "/ca.crl", "")
	p.serve("/ca.crl", p.crl(ca, before, after, nil))
	p.serve("/root.crl", p.crl(root, before, after, nil, ca))
	return Provider{issuance: certs(root)}, leaf, ca
}

func (p *pki) make(name string, isCA bool, key *ecdsa.PrivateKey, parent *identity, crlPath, caPath string, moreLists ...string) identity {
	p.t.Helper()
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		BasicConstraintsValid: true, IsCA: isCA,
	}
	if isCA {
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	}
	if crlPath != "" {
		template.CRLDistributionPoints = append([]string{p.url + crlPath}, moreLists...)
	}
	if caPath != "" {
		template.IssuingCertificateURL = []string{p.url + caPath}
	}
	issuerCert, issuerKey := template, key
	if parent != nil {
		issuerCert, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuerCert, &key.PublicKey, issuerKey)
	if err != nil {
		p.t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		p.t.Fatal(err)
	}
	return identity{cert, key}
}

func (p *pki) crl(ca identity, thisUpdate, nextUpdate time.Time, extra []pkix.Extension, revoked ...identity) []byte {
	p.t.Helper()
	list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: thisUpdate, NextUpdate: nextUpdate, ExtraExtensions: extra}
	for _, r := range revoked {
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: r.cert.SerialNumber, RevocationTime: thisUpdate})
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, ca.cert, ca.key)
	if err != nil {
		p.t.Fatal(err)
	}
	return der
}

func certs(ids ...identity) []*x509.Certificate {
	var out []*x509.Certificate
	for _, id := range ids {
		out = append(out, id.cert)
	}
	return out
}

func TestRevocation(t *testing.T) {
	now := time.Now()
	before, after := now.Add(-time.Hour), now.Add(48*time.Hour)

	tests := []struct {
		name    string
		prepare func(p *pki) (Provider, []*x509.Certificate)
		want    string // part of the error; empty: accepted
	}{
		{"CA in the trusted list", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			leaf := p.issue("leaf", false, &ca, "/ca.crl", "")
			p.serve("/ca.crl", p.crl(ca, before, after, nil, p.issue("other", false, &ca, "", "")))
			return Provider{issuance: certs(ca)}, certs(leaf)
		}, ""},
		{"leaf in the trusted list, CA from its address", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			leaf := p.issue("leaf", false, &ca, "/ca.crl", "/ca.crt")
			p.serve("/ca.crt", ca.cert.Raw)
			p.serve("/ca.crl", p.crl(ca, before, after, nil))
			return Provider{issuance: certs(leaf)}, certs(leaf)
		}, ""},
		{"leaf and its CA in the trusted list", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			leaf := p.issue("leaf", false, &ca, "/ca.crl", "")
			p.serve("/ca.crl", p.crl(ca, before, after, nil))
			return Provider{issuance: certs(leaf, ca)}, certs(leaf)
		}, ""},
		{"address written by a revoked CA", func(p *pki) (Provider, []*x509.Certificate) {
			provider, _, ca := p.revokedCA(before, after)
			return provider, certs(p.issue("leaf", false, &ca, "/internal", ""), ca)
		}, "revoked"},
		{"leaf in the trusted list, revoked", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			leaf := p.issue("leaf", false, &ca, "/ca.crl", "/ca.crt")
			p.serve("/ca.crt", ca.cert.Raw)
			p.serve("/ca.crl", p.crl(ca, before, after, nil, leaf))
			return Provider{issuance: certs(leaf)}, certs(leaf)
		}, "revoked"},
		{"intermediate CA revoked", func(p *pki) (Provider, []*x509.Certificate) {
			root := p.issue("root", true, nil, "", "")
			ca := p.issue("ca", true, &root, "/root.crl", "")
			leaf := p.issue("leaf", false, &ca, "/ca.crl", "")
			p.serve("/ca.crl", p.crl(ca, before, after, nil))
			p.serve("/root.crl", p.crl(root, before, after, nil, ca))
			return Provider{issuance: certs(root)}, certs(leaf, ca)
		}, "revoked"},
		{"the anchor itself is not checked", func(p *pki) (Provider, []*x509.Certificate) {
			root := p.issue("root", true, nil, "", "")
			ca := p.issue("ca", true, &root, "/missing.crl", "")
			leaf := p.issue("leaf", false, &ca, "/ca.crl", "")
			p.serve("/ca.crl", p.crl(ca, before, after, nil))
			return Provider{issuance: certs(ca)}, certs(leaf, ca)
		}, ""},
		{"leaf in the trusted list, the CA above it is not checked", func(p *pki) (Provider, []*x509.Certificate) {
			root := p.issue("root", true, nil, "", "")
			ca := p.issue("ca", true, &root, "/missing.crl", "")
			leaf := p.issue("leaf", false, &ca, "/ca.crl", "")
			p.serve("/ca.crl", p.crl(ca, before, after, nil))
			return Provider{issuance: certs(leaf)}, certs(leaf, ca, root)
		}, ""},
		{"revoked CA behind a self-signed twin", func(p *pki) (Provider, []*x509.Certificate) {
			provider, leaf, ca := p.revokedCA(before, after)
			return provider, certs(leaf, p.twin(ca, nil, "/internal"), ca)
		}, "revoked"},
		{"revoked CA behind a twin of another CA", func(p *pki) (Provider, []*x509.Certificate) {
			provider, leaf, ca := p.revokedCA(before, after)
			other := p.issue("other", true, nil, "", "")
			return provider, certs(leaf, p.twin(ca, &other, "/internal"), ca, other)
		}, "revoked"},
		{"revoked CA that its root certified again", func(p *pki) (Provider, []*x509.Certificate) {
			provider, leaf, ca := p.revokedCA(before, after)
			root := identity{provider.issuance[0], p.rootKey}
			return provider, certs(leaf, ca, p.twin(ca, &root, "/root.crl"))
		}, ""},
		{"chain that ends at no anchor", func(p *pki) (Provider, []*x509.Certificate) {
			ca, other := p.issue("ca", true, nil, "", ""), p.issue("other", true, nil, "", "")
			return Provider{issuance: certs(other)}, certs(p.issue("leaf", false, &ca, "", ""), ca)
		}, "not in the trusted list"},
		{"second address of the list", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			leaf := p.issue("leaf", false, &ca, "/missing.crl", "", p.url+"/ca.crl")
			p.serve("/ca.crl", p.crl(ca, before, after, nil, leaf))
			return Provider{issuance: certs(ca)}, certs(leaf)
		}, "revoked"},
		{"list of a CA with another name and the same key", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			other := p.make("other", true, ca.key, nil, "", "")
			p.serve("/ca.crl", p.crl(other, before, after, nil))
			return Provider{issuance: certs(ca)}, certs(p.issue("leaf", false, &ca, "/ca.crl", ""))
		}, "signature of the CA"},
		{"entry with a critical extension", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			list := &x509.RevocationList{Number: big.NewInt(1), ThisUpdate: before, NextUpdate: after,
				RevokedCertificateEntries: []x509.RevocationListEntry{{SerialNumber: big.NewInt(5), RevocationTime: before,
					ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 29}, Critical: true, Value: []byte{0x30, 0x00}}}}}}
			der, err := x509.CreateRevocationList(rand.Reader, list, ca.cert, ca.key)
			if err != nil {
				p.t.Fatal(err)
			}
			p.serve("/ca.crl", der)
			return Provider{issuance: certs(ca)}, certs(p.issue("leaf", false, &ca, "/ca.crl", ""))
		}, "an entry has the critical extension"},
		{"list too large", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			p.serve("/ca.crl", append(p.crl(ca, before, after, nil), make([]byte, maxResponseBytes)...))
			return Provider{issuance: certs(ca)}, certs(p.issue("leaf", false, &ca, "/ca.crl", ""))
		}, "is larger than"},
		{"no list named", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			return Provider{issuance: certs(ca)}, certs(p.issue("leaf", false, &ca, "", ""))
		}, ""},
		{"list not there", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			return Provider{issuance: certs(ca)}, certs(p.issue("leaf", false, &ca, "/ca.crl", ""))
		}, "answered 404"},
		{"CA not known", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			leaf := p.issue("leaf", false, &ca, "/ca.crl", "")
			p.serve("/ca.crl", p.crl(ca, before, after, nil))
			return Provider{}, certs(leaf)
		}, "is not known"},
		{"another CA at the address", func(p *pki) (Provider, []*x509.Certificate) {
			ca, fake := p.issue("ca", true, nil, "", ""), p.issue("ca", true, nil, "", "")
			leaf := p.issue("leaf", false, &ca, "/ca.crl", "/ca.crt")
			p.serve("/ca.crt", fake.cert.Raw)
			p.serve("/ca.crl", p.crl(fake, before, after, nil))
			return Provider{issuance: certs(leaf)}, certs(leaf)
		}, "it is another one"},
		{"list signed by another key", func(p *pki) (Provider, []*x509.Certificate) {
			ca, fake := p.issue("ca", true, nil, "", ""), p.issue("ca", true, nil, "", "")
			leaf := p.issue("leaf", false, &ca, "/ca.crl", "")
			p.serve("/ca.crl", p.crl(fake, before, after, nil))
			return Provider{issuance: certs(ca)}, certs(leaf)
		}, "signature of the CA"},
		{"list expired", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			p.serve("/ca.crl", p.crl(ca, before, now.Add(-time.Minute), nil))
			return Provider{issuance: certs(ca)}, certs(p.issue("leaf", false, &ca, "/ca.crl", ""))
		}, "it is expired"},
		{"list of the future", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			p.serve("/ca.crl", p.crl(ca, now.Add(time.Hour), after, nil))
			return Provider{issuance: certs(ca)}, certs(p.issue("leaf", false, &ca, "/ca.crl", ""))
		}, "not valid yet"},
		{"list of only some certificates", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			idp := pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 28}, Critical: true, Value: []byte{0x30, 0x00}}
			p.serve("/ca.crl", p.crl(ca, before, after, []pkix.Extension{idp}))
			return Provider{issuance: certs(ca)}, certs(p.issue("leaf", false, &ca, "/ca.crl", ""))
		}, "critical extension"},
		{"not a list", func(p *pki) (Provider, []*x509.Certificate) {
			ca := p.issue("ca", true, nil, "", "")
			p.serve("/ca.crl", []byte("<html>"))
			return Provider{issuance: certs(ca)}, certs(p.issue("leaf", false, &ca, "/ca.crl", ""))
		}, "not a CRL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := newPKI(t)
			provider, chain := tt.prepare(p)
			err := NewRevocation().Check(context.Background(), provider, chain)
			if tt.want == "" && err != nil {
				t.Fatalf("want it accepted, got %v", err)
			}
			if tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)) {
				t.Fatalf("want an error with %q, got %v", tt.want, err)
			}
			if (tt.want == "revoked") != errors.Is(err, ErrRevoked) {
				t.Errorf("ErrRevoked does not match: %v", err)
			}
			if p.count("/internal") > 0 {
				t.Error("it followed an address that no trusted CA signed")
			}
		})
	}
}

func TestRevocationRefusesAListAddressItCannotUse(t *testing.T) {
	p := newPKI(t)
	ca := p.issue("ca", true, nil, "", "")
	p.url = "ldap://ca.example"
	leaf := p.issue("leaf", false, &ca, "/ca.crl", "")
	err := NewRevocation().Check(context.Background(), Provider{issuance: certs(ca)}, certs(leaf))
	if err == nil || !strings.Contains(err.Error(), "cannot be consulted") {
		t.Fatalf("got %v", err)
	}
}

func TestRevocationKeepsTheList(t *testing.T) {
	start := time.Now()
	now := start
	p := newPKI(t)
	ca := p.issue("ca", true, nil, "", "")
	leaf := p.issue("leaf", false, &ca, "/ca.crl", "")
	r := NewRevocation()
	r.now = func() time.Time { return now }
	check := func() error {
		return r.Check(context.Background(), Provider{issuance: certs(ca)}, certs(leaf))
	}
	step := func(after time.Duration, wantOK bool, wantHits int) {
		t.Helper()
		now = start.Add(after)
		if err := check(); (err == nil) != wantOK {
			t.Fatalf("after %s: %v, want accepted %v", after, err, wantOK)
		}
		if got := p.count("/ca.crl"); got != wantHits {
			t.Fatalf("after %s: %d downloads, want %d", after, got, wantHits)
		}
	}

	p.serve("/ca.crl", p.crl(ca, start.Add(-time.Hour), start.Add(150*time.Minute), nil))
	step(0, true, 1)
	step(59*time.Minute, true, 1)

	// Not available: the one in memory is still valid.
	p.serve("/ca.crl", nil)
	step(61*time.Minute, true, 2)
	step(61*time.Minute+30*time.Second, true, 2)

	// An older list does not replace it.
	p.serve("/ca.crl", p.crl(ca, start.Add(-2*time.Hour), start.Add(40*time.Hour), nil))
	step(63*time.Minute, true, 3)

	// It expires and nothing newer is there.
	p.serve("/ca.crl", nil)
	step(151*time.Minute, false, 4)

	p.serve("/ca.crl", p.crl(ca, start.Add(150*time.Minute), start.Add(170*time.Minute), nil))
	step(153*time.Minute, true, 5)

	// The end of the list comes before the next hour.
	p.serve("/ca.crl", p.crl(ca, start.Add(170*time.Minute), start.Add(40*time.Hour), nil, leaf))
	step(171*time.Minute, false, 6)
	if err := check(); !errors.Is(err, ErrRevoked) {
		t.Fatalf("got %v, want ErrRevoked", err)
	}
}

func TestRevocationKeepsTheListOfEachCA(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	good, other := p.issue("good", true, nil, "", ""), p.issue("other", true, nil, "", "")
	goodLeaf := p.issue("leaf", false, &good, "/ca.crl", "")
	otherLeaf := p.issue("leaf", false, &other, "/ca.crl", "")
	p.serve("/ca.crl", p.crl(good, now.Add(-time.Hour), now.Add(48*time.Hour), nil))
	r := NewRevocation()

	// The same address: a failure for one CA says nothing about the other.
	for range 2 {
		if r.Check(context.Background(), Provider{issuance: certs(other)}, certs(otherLeaf)) == nil {
			t.Fatal("a list of another CA was accepted")
		}
		if err := r.Check(context.Background(), Provider{issuance: certs(good)}, certs(goodLeaf)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRevocationBadSignatureDoesNotReplaceTheList(t *testing.T) {
	p := newPKI(t)
	start := time.Now()
	now := start
	ca, fake := p.issue("ca", true, nil, "", ""), p.issue("ca", true, nil, "", "")
	leaf := p.issue("leaf", false, &ca, "/ca.crl", "")
	r := NewRevocation()
	r.now = func() time.Time { return now }

	p.serve("/ca.crl", p.crl(ca, start.Add(-time.Hour), start.Add(40*time.Hour), nil))
	for _, after := range []time.Duration{0, 2 * time.Hour} {
		now = start.Add(after)
		if err := r.Check(context.Background(), Provider{issuance: certs(ca)}, certs(leaf)); err != nil {
			t.Fatalf("after %s: %v", after, err)
		}
		p.serve("/ca.crl", p.crl(fake, start, start.Add(40*time.Hour), nil, leaf))
	}
	if got := p.count("/ca.crl"); got != 2 {
		t.Fatalf("%d downloads, want 2", got)
	}
}

func TestRevocationForgetsACancelledDownload(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	ca := p.issue("ca", true, nil, "", "")
	leaf := p.issue("leaf", false, &ca, "/ca.crl", "")
	p.serve("/ca.crl", p.crl(ca, now.Add(-time.Hour), now.Add(48*time.Hour), nil))
	r := NewRevocation()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if r.Check(cancelled, Provider{issuance: certs(ca)}, certs(leaf)) == nil {
		t.Fatal("accepted without a list")
	}
	if err := r.Check(context.Background(), Provider{issuance: certs(ca)}, certs(leaf)); err != nil {
		t.Fatal(err)
	}
}

func TestRevocationRedirects(t *testing.T) {
	r := NewRevocation()
	hop := 0
	get := func(target func(self string, hop int) string) error {
		var server *httptest.Server
		hop = 0
		server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hop++
			if to := target(server.URL, hop); to != "" {
				w.Header().Set("Location", to)
				w.WriteHeader(http.StatusFound)
			}
		}))
		defer server.Close()
		_, err := r.download(context.Background(), server.URL)
		return err
	}
	if err := get(func(self string, hop int) string {
		if hop > 3 {
			return ""
		}
		return self
	}); err != nil {
		t.Errorf("three redirects: %v", err)
	}
	if err := get(func(self string, _ int) string { return self }); err == nil || !strings.Contains(err.Error(), "too many redirects") || hop != 4 {
		t.Errorf("endless redirects: %v after %d requests", err, hop)
	}
	if err := get(func(string, int) string { return "ftp://ca.example/ca.crl" }); err == nil || !strings.Contains(err.Error(), "only an absolute http") {
		t.Errorf("redirect to another scheme: %v", err)
	}
}

// Whoever has the key of a trusted leaf can send many certificates of its CA.
func TestRevocationKeepsOneListPerCA(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	ca := p.issue("ca", true, nil, "", "")
	leaf := p.issue("leaf", false, &ca, "/ca.crl", "")
	p.serve("/ca.crl", p.crl(ca, now.Add(-time.Hour), now.Add(48*time.Hour), nil))
	r := NewRevocation()
	for range 5 {
		if err := r.Check(context.Background(), Provider{issuance: certs(leaf)}, certs(leaf, p.twin(ca, nil, ""))); err != nil {
			t.Fatal(err)
		}
	}
	if len(r.crls) != 1 || p.count("/ca.crl") != 1 {
		t.Errorf("%d lists in memory and %d downloads, want 1 and 1", len(r.crls), p.count("/ca.crl"))
	}
}

func TestRevocationCAAtTheSameAddress(t *testing.T) {
	p := newPKI(t)
	now := time.Now()
	good, other := p.issue("good", true, nil, "", ""), p.issue("other", true, nil, "", "")
	p.serve("/ca.crt", good.cert.Raw)
	p.serve("/ca.crl", p.crl(good, now.Add(-time.Hour), now.Add(48*time.Hour), nil))
	r := NewRevocation()
	bad := p.issue("leaf", false, &other, "/ca.crl", "/ca.crt")
	if r.Check(context.Background(), Provider{issuance: certs(bad)}, certs(bad)) == nil {
		t.Fatal("the certificate of another CA was accepted")
	}
	leaf := p.issue("leaf", false, &good, "/ca.crl", "/ca.crt")
	if err := r.Check(context.Background(), Provider{issuance: certs(leaf)}, certs(leaf)); err != nil {
		t.Fatal(err)
	}
}
