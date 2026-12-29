// Package trust answers one question: is a signer a provider that a given
// trusted list names. A List of Trusted Entities (LoTE, ETSI TS 119 602) must
// carry the signature of the configured list signer.
//
// For a credential, its type selects the list: its scheme in the catalogue of
// attestations (trustedAuthorities) names it. Trust anchors of one list are
// never used for another (ARF 3.0 OIA_12 to OIA_15).
package trust

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
)

const (
	fetchTimeout     = 10 * time.Second
	maxResponseBytes = 4 << 20
	// refreshAfter is the age at which a document is downloaded again.
	refreshAfter = time.Hour
	// retryAfter is the wait after a failed download before the next one.
	retryAfter = time.Minute
)

// ErrNotTrusted is the answer for a signer that the list does not name.
var ErrNotTrusted = errors.New("the signer is not in the trusted list")

// Provider is an entity named by a trusted list.
type Provider struct {
	Name       string
	issuance   []*x509.Certificate
	revocation []*x509.Certificate
	forTests   bool
}

// ForTests tells whether this provider is in no trusted list, and is accepted
// only because of Config.TestProvidersFile.
func (p Provider) ForTests() bool { return p.forTests }

// CheckStatusSigner checks the certificate chain (leaf first) that signed the
// revocation information of a credential of this issuer, against the
// Revocation services of the same provider (ARF 3.0 PPNot_03a, PuBPNot_05).
func (p Provider) CheckStatusSigner(chain []*x509.Certificate) error {
	if !anchored(chain, p.revocation, time.Now()) {
		return fmt.Errorf("the signer of the status list is not a revocation service of %q", p.Name)
	}
	return nil
}

// MdocStatusSigner checks who signed the list of an mdoc whose MSO was signed
// by msoChain (leaf first), which is of this provider. It accepts:
//   - a Revocation service of the provider in the trusted list, as
//     CheckStatusSigner does;
//   - a chain that ends in certificate, which the MSO has for its list
//     (CIR (EU) 2024/2979, EAA-6.2.10.1-06.1.1);
//   - without it, a certificate signed by the one that signed the signer of the
//     MSO (EAA-6.2.10.1-06.2.1). The signer of the MSO itself is one of them.
func (p Provider) MdocStatusSigner(msoChain []*x509.Certificate, certificate *x509.Certificate) func(chain []*x509.Certificate) error {
	return func(chain []*x509.Certificate) error {
		listed := p.CheckStatusSigner(chain)
		if listed == nil {
			return nil
		}
		now := time.Now()
		var anchors []*x509.Certificate
		if certificate != nil {
			anchors = append(anchors, certificate)
		} else {
			// x5chain is not signed: only what a verified path has counts.
			for _, path := range verifiedPaths(msoChain, p.issuance, now) {
				if len(path) == 1 {
					path = append(path, signerOf(path[0], msoChain[1:])...)
				}
				anchors = append(anchors, path[:min(2, len(path))]...)
			}
		}
		if anchored(chain, anchors, now) {
			return nil
		}
		return listed
	}
}

// signerOf returns the certificate of chain that signed leaf, when the trusted
// list names the leaf itself and says nothing of its CA. The signature of the
// leaf proves its key: with ECDSA nobody can make a key pair of their own that
// fits a signature that exists. With RSA they can, so an RSA certificate does
// not count. Nothing proves the rest of that certificate, its dates and its
// limits, because x5chain is not signed: who has the key of an expired CA can
// say that it is valid. Only a CA in the trusted list closes that.
func signerOf(leaf *x509.Certificate, chain []*x509.Certificate) []*x509.Certificate {
	for _, c := range chain {
		if _, ok := c.PublicKey.(*ecdsa.PublicKey); ok && !c.Equal(leaf) && leaf.CheckSignatureFrom(c) == nil {
			return []*x509.Certificate{c}
		}
	}
	return nil
}

// AuthorityKeyIDs returns the Authority Key Identifiers of the certificates
// between the leaf of chain and this provider. A certificate that chain brings
// and that signs nothing of that path does not count: anyone can add one.
func (p Provider) AuthorityKeyIDs(chain []*x509.Certificate) [][]byte {
	var ids [][]byte
	for _, path := range p.issuancePaths(chain, time.Now()) {
		for _, certificate := range path {
			if len(certificate.AuthorityKeyId) > 0 {
				ids = append(ids, certificate.AuthorityKeyId)
			}
		}
	}
	return ids
}

// issuancePaths returns the verified paths of chain to this provider.
func (p Provider) issuancePaths(chain []*x509.Certificate, now time.Time) [][]*x509.Certificate {
	if len(p.issuance) == 0 && len(chain) > 0 {
		// A provider without anchors was not found in a list (Lists always
		// gives them): only the leaf is known.
		return [][]*x509.Certificate{chain[:1]}
	}
	return verifiedPaths(chain, p.issuance, now)
}

// Config says where the trust information comes from.
type Config struct {
	// RegistryURL is the base URL of the catalogue of attestations. Only
	// FindIssuer needs it.
	RegistryURL string
	// ListSignerFile is a PEM certificate, the signer of the lists. Empty:
	// the signer of the Ohvea sandbox lists.
	ListSignerFile string
	// TestProvidersFile is a PEM file of providers accepted besides every
	// list. For conformance tests and local development only. Empty: none.
	TestProvidersFile string
}

//go:embed list-signer.pem
var sandboxListSigner []byte

// Lists checks signers against the trusted lists. It downloads the catalogue
// and the lists when they are needed and keeps them in memory.
type Lists struct {
	client        *http.Client
	registryURL   string
	signer        *x509.Certificate
	testProviders []Provider
	now           func() time.Time

	catalogue document[map[string][]authority]
	mu        sync.Mutex // guards lists, not the documents in it
	lists     map[string]*document[list]
	trusted   map[string]*document[trustedList]
}

// authority is a list that the catalogue names for a credential type: a LoTE,
// or the List of the Lists for a qualified attestation.
type authority struct {
	url  string
	lote bool
}

// New builds a Lists from cfg.
func New(cfg Config) (*Lists, error) {
	signerPEM := sandboxListSigner
	if cfg.ListSignerFile != "" {
		b, err := os.ReadFile(cfg.ListSignerFile)
		if err != nil {
			return nil, fmt.Errorf("trust: list signer: %w", err)
		}
		signerPEM = b
	}
	signers, err := parsePEM(signerPEM)
	if err != nil {
		return nil, fmt.Errorf("trust: list signer: %w", err)
	}
	if len(signers) != 1 {
		return nil, fmt.Errorf("trust: list signer: want one certificate, got %d", len(signers))
	}

	var testProviders []Provider
	if cfg.TestProvidersFile != "" {
		b, err := os.ReadFile(cfg.TestProvidersFile)
		if err != nil {
			return nil, fmt.Errorf("trust: test providers: %w", err)
		}
		certs, err := parsePEM(b)
		if err != nil {
			return nil, fmt.Errorf("trust: test providers: %w", err)
		}
		for _, c := range certs {
			anchor := []*x509.Certificate{c}
			testProviders = append(testProviders, Provider{Name: c.Subject.String(), issuance: anchor, revocation: anchor, forTests: true})
		}
	}

	return &Lists{
		client: &http.Client{
			Timeout:   fetchTimeout,
			Transport: telemetry.Transport(http.DefaultTransport),
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) > 3 {
					return errors.New("too many redirects")
				}
				return requireHTTPS(req.URL)
			},
		},
		registryURL:   strings.TrimRight(cfg.RegistryURL, "/"),
		signer:        signers[0],
		testProviders: testProviders,
		now:           time.Now,
		lists:         map[string]*document[list]{},
		trusted:       map[string]*document[trustedList]{},
	}, nil
}

// TestProviders is the number of providers accepted only for tests.
func (l *Lists) TestProviders() int { return len(l.testProviders) }

// FindIssuer returns the provider that chain (leaf first) belongs to, from
// the trusted list of credentialType: an SD-JWT VC vct or an mdoc docType.
// The error is ErrNotTrusted when the list does not name it, and another one
// when the list is not available: both refuse the credential.
func (l *Lists) FindIssuer(ctx context.Context, credentialType string, chain []*x509.Certificate) (Provider, error) {
	now := l.now()
	if issuer, ok := findProvider(l.testProviders, chain, now); ok {
		return issuer, nil
	}

	catalogue, err := l.catalogue.get(now, func() (map[string][]authority, error) { return l.fetchCatalogue(ctx) })
	if err != nil {
		return Provider{}, fmt.Errorf("the catalogue of attestations is not available: %w", err)
	}
	authorities := catalogue[credentialType]
	if len(authorities) == 0 {
		return Provider{}, fmt.Errorf("the catalogue of attestations names no trusted list for %q", credentialType)
	}
	// The provider may be in any of them. A list that cannot be read is
	// reported only when no other one has the provider.
	var failures []error
	for _, a := range authorities {
		find := l.FindProvider
		if !a.lote {
			find = l.findQualified
		}
		provider, err := find(ctx, a.url, chain)
		if err == nil {
			return provider, nil
		}
		if !errors.Is(err, ErrNotTrusted) {
			failures = append(failures, err)
		}
	}
	if len(failures) > 0 {
		return Provider{}, errors.Join(failures...)
	}
	return Provider{}, ErrNotTrusted
}

// FindProvider returns the provider of the list at listURL that chain (leaf
// first) belongs to. The errors are those of FindIssuer.
func (l *Lists) FindProvider(ctx context.Context, listURL string, chain []*x509.Certificate) (Provider, error) {
	now := l.now()
	if provider, ok := findProvider(l.testProviders, chain, now); ok {
		return provider, nil
	}
	current, err := l.currentList(ctx, listURL, now)
	if err != nil {
		return Provider{}, err
	}
	if provider, ok := findProvider(current.providers, chain, now); ok {
		return provider, nil
	}
	return Provider{}, ErrNotTrusted
}

// Names returns the names of the providers of the list at listURL, without the
// ones accepted only for tests.
func (l *Lists) Names(ctx context.Context, listURL string) ([]string, error) {
	current, err := l.currentList(ctx, listURL, l.now())
	if err != nil {
		return nil, err
	}
	var names []string
	for _, provider := range current.providers {
		names = append(names, provider.Name)
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}

func (l *Lists) currentList(ctx context.Context, listURL string, now time.Time) (list, error) {
	doc := documentAt(&l.mu, l.lists, listURL)
	current, err := doc.get(now, func() (list, error) { return l.fetchList(ctx, listURL, doc.value) })
	if err == nil && !now.Before(current.nextUpdate) {
		err = fmt.Errorf("it expired on %s", current.nextUpdate.Format(time.RFC3339))
	}
	if err != nil {
		return list{}, fmt.Errorf("the trusted list %s is not available: %w", listURL, err)
	}
	return current, nil
}

// documentAt returns the document of url in docs, a new one the first time.
func documentAt[T any](mu *sync.Mutex, docs map[string]*document[T], url string) *document[T] {
	mu.Lock()
	defer mu.Unlock()
	doc, ok := docs[url]
	if !ok {
		doc = &document[T]{}
		docs[url] = doc
	}
	return doc
}

// document is a downloaded document. When a new download fails, the previous
// one stays in use.
type document[T any] struct {
	mu    sync.Mutex
	value T
	ok    bool
	next  time.Time // when to download again
	err   error     // of the last download
}

func (d *document[T]) get(now time.Time, fetch func() (T, error)) (T, error) {
	return d.getUntil(now, fetch, nil)
}

// getUntil is get for a document with an end: it is downloaded again then,
// also when that is before refreshAfter. A nil end is no end.
func (d *document[T]) getUntil(now time.Time, fetch func() (T, error), end func(T) time.Time) (T, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !now.Before(d.next) {
		value, err := fetch()
		d.err = err
		if err == nil {
			d.value, d.ok, d.next = value, true, now.Add(refreshAfter)
			if end != nil && end(value).Before(d.next) {
				d.next = end(value)
			}
		} else if !errors.Is(err, context.Canceled) {
			// A caller that went away says nothing about the server.
			d.next = now.Add(retryAfter)
		}
	}
	if d.ok {
		return d.value, nil
	}
	return d.value, d.err
}

// fetchCatalogue reads, for every credential type, its lists.
func (l *Lists) fetchCatalogue(ctx context.Context) (map[string][]authority, error) {
	body, err := l.download(ctx, l.registryURL+"/api/v1/schemes", "application/json")
	if err != nil {
		return nil, err
	}
	var definitions []struct {
		Scheme struct {
			TrustedAuthorities []struct {
				FrameworkType string `json:"frameworkType"`
				Value         string `json:"value"`
				IsLoTE        bool   `json:"isLoTE"`
			} `json:"trustedAuthorities"`
			Schemas []struct {
				TypeIdentifier string `json:"typeIdentifier"`
			} `json:"schemas"`
		} `json:"scheme"`
	}
	if err := json.Unmarshal(body, &definitions); err != nil {
		return nil, fmt.Errorf("parsing the catalogue: %w", err)
	}
	lists := map[string][]authority{}
	for _, d := range definitions {
		for _, a := range d.Scheme.TrustedAuthorities {
			if a.FrameworkType != "etsi_tl" {
				continue
			}
			for _, s := range d.Scheme.Schemas {
				lists[s.TypeIdentifier] = append(lists[s.TypeIdentifier], authority{url: a.Value, lote: a.IsLoTE})
			}
		}
	}
	return lists, nil
}

func (l *Lists) fetchList(ctx context.Context, listURL string, previous list) (list, error) {
	body, err := l.download(ctx, listURL, "application/jose")
	if err != nil {
		return list{}, err
	}
	next, err := parseList(body, l.signer, l.now())
	if err != nil {
		return list{}, err
	}
	if next.sequence < previous.sequence {
		return list{}, fmt.Errorf("sequence number %d is older than %d", next.sequence, previous.sequence)
	}
	return next, nil
}

func (l *Lists) download(ctx context.Context, rawURL, accept string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if err := requireHTTPS(req.URL); err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	resp, err := l.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d", rawURL, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxResponseBytes {
		return nil, fmt.Errorf("%s is larger than %d bytes", rawURL, maxResponseBytes)
	}
	return body, nil
}

func requireHTTPS(u *url.URL) error {
	if u.Scheme != "https" || u.Hostname() == "" {
		return errors.New("only an absolute https URL is allowed")
	}
	return nil
}

func findProvider(providers []Provider, chain []*x509.Certificate, now time.Time) (Provider, bool) {
	for _, provider := range providers {
		if anchored(chain, provider.issuance, now) {
			return provider, true
		}
	}
	return Provider{}, false
}

// anchored tells whether chain (leaf first) ends at one of the anchors: the
// leaf is an anchor itself, or an anchor that is a CA issued it.
func anchored(chain, anchors []*x509.Certificate, now time.Time) bool {
	return len(verifiedPaths(chain, anchors, now)) > 0
}

// verifiedPaths returns every path from the leaf of chain to one of the
// anchors, both included. A leaf that is an anchor is a path of one.
func verifiedPaths(chain, anchors []*x509.Certificate, now time.Time) [][]*x509.Certificate {
	if len(chain) == 0 {
		return nil
	}
	leaf := chain[0]
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	for _, anchor := range anchors {
		if leaf.Equal(anchor) {
			return [][]*x509.Certificate{{leaf}}
		}
		if anchor.IsCA {
			roots.AddCert(anchor)
		}
	}
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	paths, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil
	}
	return paths
}

func parsePEM(data []byte) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			break
		}
		data = rest
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, errors.New("no PEM certificate")
	}
	return certs, nil
}
