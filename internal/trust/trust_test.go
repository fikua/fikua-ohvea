package trust

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
)

const (
	pidType   = "urn:eudi:pid:1"
	qeaaType  = "urn:example:diploma:1"
	padroType = "urn:fikua:padro:barcelona:1"
	svcType   = "http://uri.etsi.org/19602/SvcType/"
)

type identity struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// newIdentity issues a certificate, self-signed when parent is nil.
func newIdentity(t *testing.T, name string, isCA bool, parent *identity) identity {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	issuerCert, issuerKey := template, key
	if parent != nil {
		issuerCert, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuerCert, &key.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return identity{cert, key}
}

type service struct {
	kind, status string
	cert         *x509.Certificate
}

// lote signs a LoTE with one entity per group of services.
func lote(t *testing.T, signer identity, sequence int, nextUpdate time.Time, entities map[string][]service) []byte {
	t.Helper()
	var list []any
	for name, services := range entities {
		var out []any
		for _, s := range services {
			info := map[string]any{
				"ServiceTypeIdentifier": svcType + s.kind,
				"ServiceDigitalIdentity": map[string]any{"X509Certificates": []any{
					map[string]any{"val": base64.StdEncoding.EncodeToString(s.cert.Raw)},
				}},
			}
			if s.status != "" {
				info["ServiceStatus"] = s.status
			}
			out = append(out, map[string]any{"ServiceInformation": info})
		}
		list = append(list, map[string]any{
			"TrustedEntityInformation": map[string]any{"TEName": []any{map[string]any{"lang": "en", "value": name}}},
			"TrustedEntityServices":    out,
		})
	}
	payload, err := json.Marshal(map[string]any{"LoTE": map[string]any{
		"ListAndSchemeInformation": map[string]any{
			"LoTESequenceNumber": sequence, "NextUpdate": nextUpdate.UTC().Format(time.RFC3339),
		},
		"TrustedEntitiesList": list,
	}})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), signer.key))
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// sandbox serves a catalogue and the lists in lists, by name.
type sandbox struct {
	*Lists
	signer identity
	lists  map[string][]byte
	calls  map[string]int
	clock  time.Time
	base   string
}

func newSandbox(t *testing.T) *sandbox {
	t.Helper()
	s := &sandbox{signer: newIdentity(t, "signer", false, nil), lists: map[string][]byte{}, calls: map[string]int{}, clock: time.Now()}
	var base string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls[r.URL.Path]++
		if r.URL.Path == "/api/v1/schemes" {
			scheme := func(list string, types ...string) any {
				var schemas []any
				for _, typ := range types {
					schemas = append(schemas, map[string]any{"typeIdentifier": typ})
				}
				return map[string]any{"scheme": map[string]any{"schemas": schemas, "trustedAuthorities": []any{
					map[string]any{"frameworkType": "aki", "value": "x"},
					map[string]any{"frameworkType": "etsi_tl", "isLoTE": true, "value": base + list},
				}}}
			}
			_ = json.NewEncoder(w).Encode([]any{scheme("/pid", pidType, "eu.europa.ec.eudi.pid.1"), scheme("/pub-eaa", padroType),
				map[string]any{"scheme": map[string]any{
					"schemas": []any{map[string]any{"typeIdentifier": qeaaType}},
					"trustedAuthorities": []any{
						map[string]any{"frameworkType": "etsi_tl", "isLoTE": false, "value": base + "/lotl"},
						map[string]any{"frameworkType": "etsi_tl", "isLoTE": true, "value": base + "/rulebook"},
					}}}})
			return
		}
		body, ok := s.lists[r.URL.Path]
		if !ok {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	base = srv.URL
	s.base = base

	lists, err := New(Config{RegistryURL: base + "/", ListSignerFile: pemFile(t, s.signer.cert)})
	if err != nil {
		t.Fatal(err)
	}
	lists.client = srv.Client()
	lists.now = func() time.Time { return s.clock }
	s.Lists = lists
	return s
}

func pemFile(t *testing.T, certs ...*x509.Certificate) string {
	t.Helper()
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	path := filepath.Join(t.TempDir(), "certs.pem")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func (s *sandbox) find(credentialType string, chain ...*x509.Certificate) (Provider, error) {
	return s.FindIssuer(context.Background(), credentialType, chain)
}

func TestFindIssuerUsesTheListOfTheType(t *testing.T) {
	s := newSandbox(t)
	pid, padro := newIdentity(t, "pid", false, nil), newIdentity(t, "padro", false, nil)
	next := s.clock.Add(24 * time.Hour)
	s.lists["/pid"] = lote(t, s.signer, 1, next, map[string][]service{"PID Provider": {{"PID/Issuance", "", pid.cert}}})
	s.lists["/pub-eaa"] = lote(t, s.signer, 1, next, map[string][]service{"City": {{"PubEAA/Issuance", "http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/notified", padro.cert}}})

	for _, typ := range []string{pidType, "eu.europa.ec.eudi.pid.1"} {
		if issuer, err := s.find(typ, pid.cert); err != nil || issuer.Name != "PID Provider" {
			t.Errorf("%s: %+v, %v", typ, issuer, err)
		}
	}
	if issuer, err := s.find(padroType, padro.cert); err != nil || issuer.Name != "City" {
		t.Errorf("padro: %+v, %v", issuer, err)
	}
	// An anchor of one type is not an anchor of another.
	if _, err := s.find(pidType, padro.cert); !errors.Is(err, ErrNotTrusted) {
		t.Errorf("PuB-EAA provider as PID provider: %v", err)
	}
	if _, err := s.find(pidType); !errors.Is(err, ErrNotTrusted) {
		t.Errorf("empty chain: %v", err)
	}
	if _, err := s.find("urn:unknown", pid.cert); err == nil || !strings.Contains(err.Error(), "names no trusted list") {
		t.Errorf("unknown type: %v", err)
	}
	if s.calls["/pid"] != 1 || s.calls["/api/v1/schemes"] != 1 {
		t.Errorf("documents are not cached: %v", s.calls)
	}
}

// The caller names the list: no catalogue is read.
func TestFindProviderOfAList(t *testing.T) {
	s := newSandbox(t)
	wallet, pid := newIdentity(t, "wallet", false, nil), newIdentity(t, "pid", false, nil)
	s.lists["/wallet"] = lote(t, s.signer, 1, s.clock.Add(time.Hour), map[string][]service{"WP": {{"WalletSolution/Issuance", "", wallet.cert}}})
	ctx := context.Background()

	if p, err := s.FindProvider(ctx, s.base+"/wallet", []*x509.Certificate{wallet.cert}); err != nil || p.Name != "WP" {
		t.Errorf("wallet provider: %+v, %v", p, err)
	}
	if _, err := s.FindProvider(ctx, s.base+"/wallet", []*x509.Certificate{pid.cert}); !errors.Is(err, ErrNotTrusted) {
		t.Errorf("a PID provider as wallet provider: %v", err)
	}
	if _, err := s.FindProvider(ctx, s.base+"/down", []*x509.Certificate{wallet.cert}); err == nil || errors.Is(err, ErrNotTrusted) {
		t.Errorf("no list: %v", err)
	}
	if s.calls["/api/v1/schemes"] != 0 {
		t.Error("the catalogue was read")
	}
}

func TestFindIssuerFollowsTheChainToACA(t *testing.T) {
	s := newSandbox(t)
	ca := newIdentity(t, "ca", true, nil)
	sub := newIdentity(t, "sub", true, &ca)
	leaf := newIdentity(t, "leaf", false, &sub)
	notCA := newIdentity(t, "not a ca", false, nil)
	s.lists["/pid"] = lote(t, s.signer, 1, s.clock.Add(24*time.Hour), map[string][]service{
		"P": {{"PID/Issuance", "", ca.cert}, {"PID/Issuance", "", notCA.cert}},
	})

	if _, err := s.find(pidType, leaf.cert, sub.cert); err != nil {
		t.Errorf("chain to the CA: %v", err)
	}
	if _, err := s.find(pidType, leaf.cert); !errors.Is(err, ErrNotTrusted) {
		t.Errorf("chain with a gap: %v", err)
	}
	forged := newIdentity(t, "forged", false, &notCA)
	if _, err := s.find(pidType, forged.cert, notCA.cert); !errors.Is(err, ErrNotTrusted) {
		t.Errorf("issued by an anchor that is not a CA: %v", err)
	}
	s.clock = s.clock.Add(72 * time.Hour)
	if anchored([]*x509.Certificate{ca.cert}, []*x509.Certificate{ca.cert}, s.clock) {
		t.Error("an expired certificate is trusted")
	}
}

func TestOnlyUsableServicesAreAnchors(t *testing.T) {
	s := newSandbox(t)
	withdrawn, status := newIdentity(t, "withdrawn", false, nil), newIdentity(t, "status", false, nil)
	other, good := newIdentity(t, "other", false, nil), newIdentity(t, "good", false, nil)
	s.lists["/pid"] = lote(t, s.signer, 1, s.clock.Add(24*time.Hour), map[string][]service{
		"A": {{"PID/Issuance", "", good.cert}, {"PID/Revocation", "", status.cert}},
		"B": {{"PID/Issuance", "urn:withdrawn", withdrawn.cert}, {"PID/Revocation", "", other.cert}},
	})

	if _, err := s.find(pidType, withdrawn.cert); !errors.Is(err, ErrNotTrusted) {
		t.Errorf("withdrawn service: %v", err)
	}
	if _, err := s.find(pidType, status.cert); !errors.Is(err, ErrNotTrusted) {
		t.Errorf("a revocation service issued a credential: %v", err)
	}
	issuer, err := s.find(pidType, good.cert)
	if err != nil {
		t.Fatal(err)
	}
	if err := issuer.CheckStatusSigner([]*x509.Certificate{status.cert}); err != nil {
		t.Errorf("own revocation service: %v", err)
	}
	for name, c := range map[string]*x509.Certificate{"of another provider": other.cert, "issuance": good.cert} {
		if issuer.CheckStatusSigner([]*x509.Certificate{c}) == nil {
			t.Errorf("status signer %s accepted", name)
		}
	}
}

// rsaIdentities are an RSA CA and two certificates that it signed.
func rsaIdentities(t *testing.T) (ca, leaf *x509.Certificate, other identity) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(name string, isCA bool, parent *x509.Certificate, public any) *x509.Certificate {
		template := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-time.Hour),
			NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: isCA}
		if parent == nil {
			parent = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, public, key)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert
	}
	ca = issue("rsa ca", true, nil, &key.PublicKey)
	a, b := newIdentity(t, "a", false, nil), newIdentity(t, "b", false, nil)
	return ca, issue("a", false, ca, &a.key.PublicKey), identity{issue("b", false, ca, &b.key.PublicKey), b.key}
}

// CIR (EU) 2024/2979, EAA-6.2.10.1-06: who signs the list of an mdoc.
func TestTheSignerOfTheListOfAnMdoc(t *testing.T) {
	ca, stranger := newIdentity(t, "ca", true, nil), newIdentity(t, "stranger", true, nil)
	listCA := newIdentity(t, "list ca", true, nil)
	mso, listed := newIdentity(t, "mso", false, &ca), newIdentity(t, "listed", false, nil)
	sameCA, ofListCA := newIdentity(t, "same", false, &ca), newIdentity(t, "of list ca", false, &listCA)
	ofStranger := newIdentity(t, "of stranger", false, &stranger)

	// The intermediate CA signs for it, and not the root of the list.
	root := newIdentity(t, "root", true, nil)
	sub := newIdentity(t, "sub", true, &root)
	deep, ofRoot := newIdentity(t, "deep", false, &sub), newIdentity(t, "of root", false, &root)
	withRoot := Provider{Name: "C", issuance: []*x509.Certificate{root.cert}}
	rsaCA, ofRSA, underRSA := rsaIdentities(t)
	withRSA := Provider{Name: "D", issuance: []*x509.Certificate{ofRSA}}

	withCA := Provider{Name: "A", issuance: []*x509.Certificate{ca.cert}, revocation: []*x509.Certificate{listed.cert}}
	withLeaf := Provider{Name: "B", issuance: []*x509.Certificate{mso.cert}}
	for name, c := range map[string]struct {
		provider    Provider
		mso         []*x509.Certificate
		certificate *x509.Certificate
		signer      identity
		ok          bool
	}{
		"the revocation service of the list": {withCA, []*x509.Certificate{mso.cert}, nil, listed, true},
		"under the CA of the MSO signer":     {withCA, []*x509.Certificate{mso.cert}, nil, sameCA, true},
		"the MSO signer":                     {withCA, []*x509.Certificate{mso.cert}, nil, mso, true},
		"the MSO signer, a leaf in the list": {withLeaf, []*x509.Certificate{mso.cert}, nil, mso, true},
		"under another CA":                   {withCA, []*x509.Certificate{mso.cert}, nil, ofStranger, false},
		// Anyone can add a certificate to the x5chain: it is not signed.
		"under a CA that the wallet added": {withCA, []*x509.Certificate{mso.cert, stranger.cert}, nil, ofStranger, false},
		// The list names the MSO signer itself. Its CA is only in the x5chain.
		"under the CA of a leaf in the list":            {withLeaf, []*x509.Certificate{mso.cert, ca.cert}, nil, sameCA, true},
		"the same, with another certificate before":     {withLeaf, []*x509.Certificate{mso.cert, stranger.cert, ca.cert}, nil, sameCA, true},
		"a leaf in the list, a CA that did not sign it": {withLeaf, []*x509.Certificate{mso.cert, stranger.cert}, nil, ofStranger, false},
		"a leaf in the list, and no CA":                 {withLeaf, []*x509.Certificate{mso.cert}, nil, sameCA, false},
		"an RSA CA that signed the leaf in the list":    {withRSA, []*x509.Certificate{ofRSA, rsaCA}, nil, underRSA, false},
		"an MSO signer that is not in the list":         {withLeaf, []*x509.Certificate{sameCA.cert, ca.cert}, nil, sameCA, false},
		"over the CA of the MSO signer":                 {withRoot, []*x509.Certificate{deep.cert, sub.cert}, nil, ofRoot, false},
		"under the certificate of the MSO":              {withCA, []*x509.Certificate{mso.cert}, listCA.cert, ofListCA, true},
		"not under the certificate of the MSO":          {withCA, []*x509.Certificate{mso.cert}, listCA.cert, sameCA, false},
	} {
		if err := c.provider.MdocStatusSigner(c.mso, c.certificate)([]*x509.Certificate{c.signer.cert}); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAListIsRefused(t *testing.T) {
	pid := newIdentity(t, "pid", false, nil)
	entities := map[string][]service{"P": {{"PID/Issuance", "", pid.cert}}}
	for name, tc := range map[string]struct {
		body func(s *sandbox) []byte
		want string
	}{
		"another signer": {func(s *sandbox) []byte {
			return lote(t, newIdentity(t, "x", false, nil), 1, s.clock.Add(time.Hour), entities)
		}, "not of the list signer"},
		"expired": {func(s *sandbox) []byte {
			return lote(t, s.signer, 1, s.clock.Add(-time.Hour), entities)
		}, "expired"},
		"no answer": {func(*sandbox) []byte { return nil }, "503"},
		"too large": {func(*sandbox) []byte { return make([]byte, maxResponseBytes+1) }, "larger"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSandbox(t)
			if body := tc.body(s); body != nil {
				s.lists["/pid"] = body
			}
			if _, err := s.find(pidType, pid.cert); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestRefresh(t *testing.T) {
	s := newSandbox(t)
	first, second := newIdentity(t, "first", false, nil), newIdentity(t, "second", false, nil)
	start := s.clock
	expires := start.Add(5 * time.Hour)
	entities := func(i identity) map[string][]service {
		return map[string][]service{"P": {{"PID/Issuance", "", i.cert}}}
	}
	trusted := func(i identity) bool { _, err := s.find(pidType, i.cert); return err == nil }

	s.lists["/pid"] = lote(t, s.signer, 2, expires, entities(first))
	if !trusted(first) {
		t.Fatal("first version not used")
	}

	// A valid but older version does not replace the current one.
	s.lists["/pid"] = lote(t, s.signer, 1, expires, entities(second))
	s.clock = start.Add(refreshAfter)
	if trusted(second) || !trusted(first) {
		t.Error("an older version replaced the current one")
	}

	// The server is down: the current one stays, and it is not asked for
	// again at every presentation.
	delete(s.lists, "/pid")
	s.clock = s.clock.Add(retryAfter)
	calls := s.calls["/pid"]
	for range 2 {
		if !trusted(first) {
			t.Error("down: the current version is not used")
		}
	}
	if s.calls["/pid"] != calls+1 {
		t.Errorf("down: %d calls", s.calls["/pid"]-calls)
	}

	s.lists["/pid"] = lote(t, s.signer, 3, expires, entities(second))
	s.clock = s.clock.Add(retryAfter)
	if !trusted(second) || trusted(first) {
		t.Error("the new version is not used")
	}

	// No list is used after its NextUpdate.
	delete(s.lists, "/pid")
	s.clock = expires
	if trusted(second) {
		t.Error("an expired list is used")
	}
}

func TestTestProviders(t *testing.T) {
	suite, stranger := newIdentity(t, "suite", false, nil), newIdentity(t, "stranger", false, nil)
	lists, err := New(Config{RegistryURL: "http://registry.invalid", TestProvidersFile: pemFile(t, suite.cert)})
	if err != nil {
		t.Fatal(err)
	}
	if lists.TestProviders() != 1 {
		t.Errorf("TestProviders = %d", lists.TestProviders())
	}
	issuer, err := lists.FindIssuer(context.Background(), pidType, []*x509.Certificate{suite.cert})
	if err != nil || !issuer.ForTests() || issuer.CheckStatusSigner([]*x509.Certificate{suite.cert}) != nil {
		t.Errorf("test issuer: %v", err)
	}
	if _, err := lists.FindIssuer(context.Background(), pidType, []*x509.Certificate{stranger.cert}); err == nil || !strings.Contains(err.Error(), "https") {
		t.Errorf("http registry: %v", err)
	}
}

func TestNewRefusesABadConfiguration(t *testing.T) {
	a, b := newIdentity(t, "a", false, nil), newIdentity(t, "b", false, nil)
	junk := filepath.Join(t.TempDir(), "junk.pem")
	if err := os.WriteFile(junk, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]Config{
		"no signer file":   {ListSignerFile: "/does/not/exist"},
		"junk signer":      {ListSignerFile: junk},
		"two signers":      {ListSignerFile: pemFile(t, a.cert, b.cert)},
		"no test issuers":  {TestProvidersFile: "/does/not/exist"},
		"junk test issuer": {TestProvidersFile: junk},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if lists, err := New(Config{}); err != nil || lists.TestProviders() != 0 {
		t.Errorf("defaults: %v", err)
	}
}

// The embedded signer is the one the trust-lists service uses.
func TestSandboxListSignerIsCurrent(t *testing.T) {
	want, err := os.ReadFile("../../services/trust-lists/data/certs/list-signer.pem")
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(sandboxListSigner) {
		t.Error("list-signer.pem differs from services/trust-lists/data/certs/list-signer.pem")
	}
}
