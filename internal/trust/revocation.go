package trust

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
)

// ErrRevoked is the answer for a certificate that its CA revoked.
var ErrRevoked = errors.New("the certificate is revoked")

// crlClockSkew is the tolerated clock skew on the thisUpdate of a CRL.
const crlClockSkew = 5 * time.Minute

var crlDistributionPoints = asn1.ObjectIdentifier{2, 5, 29, 31}

// Revocation checks certificates against the revocation list (CRL, RFC 5280)
// that each one names. It keeps the lists in memory, one hour at most.
//
// It follows addresses found in certificates, over http too (a CRL has the
// signature of its CA). They are only those of certificates that a trusted CA
// signed.
type Revocation struct {
	client *http.Client
	now    func() time.Time

	mu      sync.Mutex // guards the maps, not the documents in them
	crls    map[string]*document[*x509.RevocationList]
	issuers map[string]*document[*x509.Certificate]
}

// NewRevocation returns a Revocation with nothing downloaded yet.
func NewRevocation() *Revocation {
	return &Revocation{
		client: &http.Client{
			Timeout:   fetchTimeout,
			Transport: telemetry.Transport(http.DefaultTransport),
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) > 3 {
					return errors.New("too many redirects")
				}
				return requireHTTP(req.URL)
			},
		},
		now:     time.Now,
		crls:    map[string]*document[*x509.RevocationList]{},
		issuers: map[string]*document[*x509.Certificate]{},
	}
}

// Check refuses chain (leaf first), which belongs to provider, when one of
// its certificates below the trust anchor is revoked (ErrRevoked) or its list
// cannot be consulted. A certificate that names no list has nothing to
// consult, and is accepted.
//
// It follows the verified paths from the leaf to an anchor of provider, never
// the certificates as they came: the sender chooses those, and could put
// before a revoked CA another certificate with its name and key.
func (r *Revocation) Check(ctx context.Context, provider Provider, chain []*x509.Certificate) error {
	paths := verifiedPaths(chain, provider.issuance, r.now())
	if len(provider.issuance) == 0 && len(chain) > 0 {
		// A provider without anchors was not found in a list (Lists always
		// gives them): only the leaf is known.
		paths = [][]*x509.Certificate{chain[:1]}
	}
	err := ErrNotTrusted
	for _, path := range paths {
		if err = r.checkPath(ctx, path, slices.Concat(provider.issuance, chain[1:])); err == nil {
			return nil
		}
	}
	return err
}

// checkPath checks path, which ends at an anchor. The anchor is not checked,
// unless it is the leaf: then its CA is in known or has to be downloaded.
func (r *Revocation) checkPath(ctx context.Context, path, known []*x509.Certificate) error {
	if len(path) == 1 {
		return r.checkOne(ctx, path[0], issuerOf(path[0], known))
	}
	// From the anchor down: the addresses that a CA wrote are followed only
	// when that CA is not revoked.
	for i := len(path) - 2; i >= 0; i-- {
		if err := r.checkOne(ctx, path[i], path[i+1]); err != nil {
			return err
		}
	}
	return nil
}

// checkOne checks cert, which issuer issued (nil: not known yet).
func (r *Revocation) checkOne(ctx context.Context, cert, issuer *x509.Certificate) error {
	if !namesRevocationList(cert) {
		return nil
	}
	err := errors.New("it has no address")
	for _, crlURL := range cert.CRLDistributionPoints {
		var crl *x509.RevocationList
		if crl, err = r.crl(ctx, crlURL, cert, issuer); err != nil {
			continue
		}
		for _, entry := range crl.RevokedCertificateEntries {
			if entry.SerialNumber.Cmp(cert.SerialNumber) == 0 {
				return ErrRevoked
			}
		}
		return nil
	}
	return fmt.Errorf("the revocation list of the certificate cannot be consulted: %w", err)
}

// crl returns the current list at crlURL, signed by the CA of cert.
func (r *Revocation) crl(ctx context.Context, crlURL string, cert, issuer *x509.Certificate) (*x509.RevocationList, error) {
	now := r.now()
	if issuer == nil {
		var err error
		if issuer, err = r.fetchIssuer(ctx, cert, now); err != nil {
			return nil, err
		}
	}

	// The key has the CA too: a list is good or bad for one CA only.
	doc := documentAt(&r.mu, r.crls, crlURL+" "+caID(issuer))
	crl, err := doc.getUntil(now, func() (*x509.RevocationList, error) {
		crl, err := r.fetchCRL(ctx, crlURL, issuer, now)
		if err == nil && doc.ok && crl.ThisUpdate.Before(doc.value.ThisUpdate) {
			return nil, errors.New("it is older than the one before")
		}
		return crl, err
	}, func(l *x509.RevocationList) time.Time { return l.NextUpdate })
	if err != nil {
		return nil, err
	}
	if !now.Before(crl.NextUpdate) {
		return nil, fmt.Errorf("it expired on %s", crl.NextUpdate.Format(time.RFC3339))
	}
	return crl, nil
}

func signedBy(crl *x509.RevocationList, issuer *x509.Certificate) error {
	if !bytes.Equal(crl.RawIssuer, issuer.RawSubject) || crl.CheckSignatureFrom(issuer) != nil {
		return errors.New("it does not have the signature of the CA of the certificate")
	}
	return nil
}

func (r *Revocation) fetchCRL(ctx context.Context, crlURL string, issuer *x509.Certificate, now time.Time) (*x509.RevocationList, error) {
	body, err := r.download(ctx, crlURL)
	if err != nil {
		return nil, err
	}
	crl, err := x509.ParseRevocationList(body)
	if err != nil {
		return nil, errors.New("it is not a CRL")
	}
	if err := signedBy(crl, issuer); err != nil {
		return nil, err
	}
	// A critical extension this code does not know changes what the list
	// says, for example a list of only some certificates (RFC 5280 §5.2).
	for _, e := range crl.Extensions {
		if e.Critical {
			return nil, fmt.Errorf("it has the critical extension %s", e.Id)
		}
	}
	for _, entry := range crl.RevokedCertificateEntries {
		for _, e := range entry.Extensions {
			if e.Critical {
				return nil, fmt.Errorf("an entry has the critical extension %s", e.Id)
			}
		}
	}
	if crl.NextUpdate.IsZero() || !now.Before(crl.NextUpdate) {
		return nil, errors.New("it is expired")
	}
	if now.Add(crlClockSkew).Before(crl.ThisUpdate) {
		return nil, errors.New("it is not valid yet")
	}
	return crl, nil
}

// fetchIssuer downloads the certificate of the CA that issued cert from the
// address that cert gives (Authority Information Access). The signature on
// cert, which is trusted, says that it is the right one.
func (r *Revocation) fetchIssuer(ctx context.Context, cert *x509.Certificate, now time.Time) (*x509.Certificate, error) {
	err := errors.New("the certificate of the CA is not known")
	for _, issuerURL := range cert.IssuingCertificateURL {
		var issuer *x509.Certificate
		issuer, err = documentAt(&r.mu, r.issuers, issuerURL+" "+digest(cert.Raw)).get(now, func() (*x509.Certificate, error) {
			body, err := r.download(ctx, issuerURL)
			if err != nil {
				return nil, err
			}
			ca, err := x509.ParseCertificate(body)
			if err != nil {
				return nil, errors.New("it is not a certificate")
			}
			if issuerOf(cert, []*x509.Certificate{ca}) == nil {
				return nil, errors.New("it is another one")
			}
			return ca, nil
		})
		if err == nil {
			return issuer, nil
		}
		err = fmt.Errorf("the certificate of the CA is not available: %w", err)
	}
	return nil, err
}

func (r *Revocation) download(ctx context.Context, rawURL string) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, errors.New("its address is not valid")
	}
	if err := requireHTTP(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.client.Do(req)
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

func requireHTTP(u *url.URL) error {
	if (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return errors.New("only an absolute http or https URL is allowed")
	}
	return nil
}

func namesRevocationList(cert *x509.Certificate) bool {
	for _, e := range cert.Extensions {
		if e.Id.Equal(crlDistributionPoints) {
			return true
		}
	}
	return false
}

// issuerOf returns the certificate of candidates that issued cert, or nil.
func issuerOf(cert *x509.Certificate, candidates []*x509.Certificate) *x509.Certificate {
	for _, c := range candidates {
		if bytes.Equal(c.RawSubject, cert.RawIssuer) && cert.CheckSignatureFrom(c) == nil {
			return c
		}
	}
	return nil
}

// caID names what of a CA certificate decides if a list is good. Not the
// whole certificate: whoever sends the chain can make many for one CA, and
// each one would keep its list in memory.
func caID(ca *x509.Certificate) string {
	return fmt.Sprintf("%s %s %d", digest(ca.RawSubject), digest(ca.RawSubjectPublicKeyInfo), ca.KeyUsage)
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
