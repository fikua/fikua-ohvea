// Package trust answers one question: is the issuer of a presented
// credential a provider that the trusted list of that credential type names.
//
// The type of the credential selects the list: its scheme in the catalogue of
// attestations (trustedAuthorities) names the List of Trusted Entities (LoTE,
// ETSI TS 119 602). The list must carry the signature of the configured list
// signer. Trust anchors of one type are never used for another (ARF 3.0
// OIA_12 to OIA_15).
package trust

import (
	"context"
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

// ErrNotTrusted is the answer for an issuer that the list does not name.
var ErrNotTrusted = errors.New("the credential issuer is not in the trusted list of this credential type")

// Issuer is a provider named by a trusted list.
type Issuer struct {
	Name       string
	issuance   []*x509.Certificate
	revocation []*x509.Certificate
}

// CheckStatusSigner checks the certificate chain (leaf first) that signed the
// revocation information of a credential of this issuer, against the
// Revocation services of the same provider (ARF 3.0 PPNot_03a, PuBPNot_05).
func (i Issuer) CheckStatusSigner(chain []*x509.Certificate) error {
	if !anchored(chain, i.revocation, time.Now()) {
		return fmt.Errorf("the signer of the status list is not a revocation service of %q", i.Name)
	}
	return nil
}

// Config says where the trust information comes from.
type Config struct {
	// RegistryURL is the base URL of the catalogue of attestations.
	RegistryURL string
	// ListSignerFile is a PEM certificate, the signer of the lists. Empty:
	// the signer of the Ohvea sandbox lists.
	ListSignerFile string
	// TestIssuersFile is a PEM file of issuers accepted for every type,
	// besides the lists. For conformance tests only, where the test suite
	// signs the credentials. Empty: none.
	TestIssuersFile string
}

//go:embed list-signer.pem
var sandboxListSigner []byte

// Lists checks issuers against the trusted lists. It downloads the catalogue
// and the lists when they are needed and keeps them in memory.
type Lists struct {
	client      *http.Client
	registryURL string
	signer      *x509.Certificate
	testIssuers []Issuer
	now         func() time.Time

	catalogue document[map[string]string]
	mu        sync.Mutex // guards lists, not the documents in it
	lists     map[string]*document[list]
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

	var testIssuers []Issuer
	if cfg.TestIssuersFile != "" {
		b, err := os.ReadFile(cfg.TestIssuersFile)
		if err != nil {
			return nil, fmt.Errorf("trust: test issuers: %w", err)
		}
		certs, err := parsePEM(b)
		if err != nil {
			return nil, fmt.Errorf("trust: test issuers: %w", err)
		}
		for _, c := range certs {
			anchor := []*x509.Certificate{c}
			testIssuers = append(testIssuers, Issuer{Name: c.Subject.String(), issuance: anchor, revocation: anchor})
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
		registryURL: strings.TrimRight(cfg.RegistryURL, "/"),
		signer:      signers[0],
		testIssuers: testIssuers,
		now:         time.Now,
		lists:       map[string]*document[list]{},
	}, nil
}

// TestIssuers is the number of issuers accepted only for tests.
func (l *Lists) TestIssuers() int { return len(l.testIssuers) }

// FindIssuer returns the provider that chain (leaf first) belongs to, from
// the trusted list of credentialType: an SD-JWT VC vct or an mdoc docType.
// The error is ErrNotTrusted when the list does not name it, and another one
// when the list is not available: both refuse the credential.
func (l *Lists) FindIssuer(ctx context.Context, credentialType string, chain []*x509.Certificate) (Issuer, error) {
	now := l.now()
	if issuer, ok := findIssuer(l.testIssuers, chain, now); ok {
		return issuer, nil
	}

	catalogue, err := l.catalogue.get(now, func() (map[string]string, error) { return l.fetchCatalogue(ctx) })
	if err != nil {
		return Issuer{}, fmt.Errorf("the catalogue of attestations is not available: %w", err)
	}
	listURL, ok := catalogue[credentialType]
	if !ok {
		return Issuer{}, fmt.Errorf("the catalogue of attestations names no trusted list for %q", credentialType)
	}
	doc := l.list(listURL)
	current, err := doc.get(now, func() (list, error) { return l.fetchList(ctx, listURL, doc.value) })
	if err == nil && !now.Before(current.nextUpdate) {
		err = fmt.Errorf("it expired on %s", current.nextUpdate.Format(time.RFC3339))
	}
	if err != nil {
		return Issuer{}, fmt.Errorf("the trusted list %s is not available: %w", listURL, err)
	}
	if issuer, ok := findIssuer(current.issuers, chain, now); ok {
		return issuer, nil
	}
	return Issuer{}, ErrNotTrusted
}

func (l *Lists) list(listURL string) *document[list] {
	l.mu.Lock()
	defer l.mu.Unlock()
	doc, ok := l.lists[listURL]
	if !ok {
		doc = &document[list]{}
		l.lists[listURL] = doc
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
	d.mu.Lock()
	defer d.mu.Unlock()
	if !now.Before(d.next) {
		value, err := fetch()
		d.err = err
		if err == nil {
			d.value, d.ok, d.next = value, true, now.Add(refreshAfter)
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

// fetchCatalogue reads, for every credential type, the URL of its LoTE.
func (l *Lists) fetchCatalogue(ctx context.Context) (map[string]string, error) {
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
	lists := map[string]string{}
	for _, d := range definitions {
		for _, a := range d.Scheme.TrustedAuthorities {
			if a.FrameworkType != "etsi_tl" || !a.IsLoTE {
				continue
			}
			for _, s := range d.Scheme.Schemas {
				lists[s.TypeIdentifier] = a.Value
			}
			break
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

func findIssuer(issuers []Issuer, chain []*x509.Certificate, now time.Time) (Issuer, bool) {
	for _, issuer := range issuers {
		if anchored(chain, issuer.issuance, now) {
			return issuer, true
		}
	}
	return Issuer{}, false
}

// anchored tells whether chain (leaf first) ends at one of the anchors: the
// leaf is an anchor itself, or an anchor that is a CA issued it.
func anchored(chain, anchors []*x509.Certificate, now time.Time) bool {
	if len(chain) == 0 {
		return false
	}
	leaf := chain[0]
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return false
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	for _, anchor := range anchors {
		if leaf.Equal(anchor) {
			return true
		}
		if anchor.IsCA {
			roots.AddCert(anchor)
		}
	}
	for _, c := range chain[1:] {
		intermediates.AddCert(c)
	}
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err == nil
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
