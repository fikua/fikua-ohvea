package trust

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"

	"github.com/fikua/fikua-ohvea/internal/xades"
)

// A credential of a qualified provider (QEAA) has its trust anchor in the
// national Trusted Lists (TS 119 612, XML). The List of the Lists says where
// each one is, and who signs it (ARF 3.0 OIA_13).
const (
	mimeTL        = "application/vnd.etsi.tsl+xml"
	typeQEAA      = "http://uri.etsi.org/TrstSvc/Svctype/EAA/Q"                        // NOSONAR: identifiers
	statusGranted = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted"        // NOSONAR
	typeLoTL      = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists" // NOSONAR
)

// trustedList is what this package uses of a TL, or of the LoTL.
type trustedList struct {
	list
	pointers []tlPointer
}

type tlPointer struct {
	location string
	signers  []*x509.Certificate
}

// findQualified returns the qualified provider that chain belongs to, from the
// national lists of the List of the Lists at lotlURL. A national list that
// cannot be read does not hide the provider of another one.
func (l *Lists) findQualified(ctx context.Context, lotlURL string, chain []*x509.Certificate) (Provider, error) {
	lotl, err := l.trustedList(ctx, lotlURL, []*x509.Certificate{l.signer})
	if err != nil {
		return Provider{}, err
	}
	var failures []error
	for _, p := range lotl.pointers {
		national, err := l.trustedList(ctx, p.location, p.signers)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if provider, ok := findProvider(national.providers, chain, l.now()); ok {
			return provider, nil
		}
	}
	if len(failures) > 0 {
		return Provider{}, errors.Join(failures...)
	}
	return Provider{}, ErrNotTrusted
}

func (l *Lists) trustedList(ctx context.Context, url string, signers []*x509.Certificate) (trustedList, error) {
	now := l.now()
	doc := documentAt(&l.mu, l.trusted, url)
	current, err := doc.get(now, func() (trustedList, error) {
		body, err := l.download(ctx, url, mimeTL)
		if err != nil {
			return trustedList{}, err
		}
		next, err := parseTL(body, signers, now)
		if err == nil && next.sequence < doc.value.sequence {
			err = fmt.Errorf("sequence number %d is older than %d", next.sequence, doc.value.sequence)
		}
		return next, err
	})
	if err == nil && !now.Before(current.nextUpdate) {
		err = fmt.Errorf("it expired on %s", current.nextUpdate.Format(time.RFC3339))
	}
	if err != nil {
		return trustedList{}, fmt.Errorf("the trusted list %s is not available: %w", url, err)
	}
	return current, nil
}

// parseTL checks the signature of a TL or of the LoTL, and reads it. Only
// granted services for qualified attestations count.
func parseTL(raw []byte, signers []*x509.Certificate, now time.Time) (trustedList, error) {
	root, err := xades.Verify(raw, signers, now)
	if err != nil {
		return trustedList{}, err
	}
	info := root.SelectElement("SchemeInformation")
	if root.Tag != "TrustServiceStatusList" || info == nil {
		return trustedList{}, errors.New("it is not a trusted list")
	}
	var out trustedList
	if out.sequence, err = strconv.Atoi(textAt(info, "./TSLSequenceNumber")); err != nil {
		return trustedList{}, errors.New("it has no sequence number")
	}
	if out.nextUpdate, err = time.Parse(time.RFC3339, textAt(info, "./NextUpdate/dateTime")); err != nil || !now.Before(out.nextUpdate) {
		return trustedList{}, errors.New("it is closed or expired")
	}
	for _, p := range info.FindElements("./PointersToOtherTSL/OtherTSLPointer") {
		if textAt(p, "./AdditionalInformation/OtherInformation/TSLType") == typeLoTL {
			continue
		}
		certs, err := certificatesAt(p, "./ServiceDigitalIdentities/ServiceDigitalIdentity")
		if err != nil {
			return trustedList{}, err
		}
		out.pointers = append(out.pointers, tlPointer{location: textAt(p, "./TSLLocation"), signers: certs})
	}
	for _, p := range root.FindElements("./TrustServiceProviderList/TrustServiceProvider") {
		provider := Provider{Name: textAt(p, "./TSPInformation/TSPName/Name")}
		for _, s := range p.FindElements("./TSPServices/TSPService/ServiceInformation") {
			if textAt(s, "./ServiceTypeIdentifier") != typeQEAA || textAt(s, "./ServiceStatus") != statusGranted {
				continue
			}
			certs, err := certificatesAt(s, "./ServiceDigitalIdentity")
			if err != nil {
				return trustedList{}, fmt.Errorf("certificate of %q: %w", provider.Name, err)
			}
			provider.issuance = append(provider.issuance, certs...)
		}
		// A TL has no service for the status of an attestation: the provider
		// signs it with the same service.
		provider.revocation = provider.issuance
		if len(provider.issuance) > 0 {
			out.providers = append(out.providers, provider)
		}
	}
	return out, nil
}

func textAt(el *etree.Element, path string) string {
	if found := el.FindElement(path); found != nil {
		return strings.TrimSpace(found.Text())
	}
	return ""
}

func certificatesAt(el *etree.Element, path string) ([]*x509.Certificate, error) {
	var certs []*x509.Certificate
	for _, c := range el.FindElements(path + "/DigitalId/X509Certificate") {
		der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c.Text()), ""))
		if err != nil {
			return nil, err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
	}
	return certs, nil
}
