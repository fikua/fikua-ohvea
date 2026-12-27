package trust

import (
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/beevik/etree"

	"github.com/fikua/fikua-ohvea/internal/xades"
)

// signedTL is a trusted list with one granted, or withdrawn, QEAA provider or
// with one pointer.
func signedTL(t *testing.T, signer identity, sequence int, next time.Time, body string) []byte {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromString(fmt.Sprintf(`<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#"><SchemeInformation><TSLSequenceNumber>%d</TSLSequenceNumber>%s</TrustServiceStatusList>`,
		sequence, fmt.Sprintf(body, next.UTC().Format(time.RFC3339)))); err != nil {
		t.Fatal(err)
	}
	raw, err := xades.Sign(doc.Root(), signer.key, signer.cert, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func digitalID(c *x509.Certificate) string {
	return "<ServiceDigitalIdentity><DigitalId><X509Certificate>" + base64.StdEncoding.EncodeToString(c.Raw) + "</X509Certificate></DigitalId></ServiceDigitalIdentity>"
}

func provides(name, kind, status string, c *x509.Certificate) string {
	return "<NextUpdate><dateTime>%s</dateTime></NextUpdate></SchemeInformation><TrustServiceProviderList><TrustServiceProvider><TSPInformation><TSPName><Name>" + name +
		"</Name></TSPName></TSPInformation><TSPServices><TSPService><ServiceInformation><ServiceTypeIdentifier>" + kind + "</ServiceTypeIdentifier>" + digitalID(c) +
		"<ServiceStatus>" + status + "</ServiceStatus></ServiceInformation></TSPService></TSPServices></TrustServiceProvider></TrustServiceProviderList>"
}

func points(to string, signer *x509.Certificate) string {
	return "<PointersToOtherTSL><OtherTSLPointer><ServiceDigitalIdentities>" + digitalID(signer) + "</ServiceDigitalIdentities><TSLLocation>" + to +
		"</TSLLocation></OtherTSLPointer></PointersToOtherTSL><NextUpdate><dateTime>%s</dateTime></NextUpdate></SchemeInformation>"
}

func TestAQualifiedProvider(t *testing.T) {
	national, qtsp, other := newIdentity(t, "national", false, nil), newIdentity(t, "qtsp", false, nil), newIdentity(t, "other", false, nil)
	const caQC = "http://uri.etsi.org/TrstSvc/Svctype/CA/QC"
	setup := func(t *testing.T) (*sandbox, time.Time) {
		s := newSandbox(t)
		next := s.clock.Add(24 * time.Hour)
		s.lists["/lotl"] = signedTL(t, s.signer, 1, next, points(s.base+"/es", national.cert))
		s.lists["/es"] = signedTL(t, national, 1, next, provides("QTSP", typeQEAA, statusGranted, qtsp.cert))
		s.lists["/rulebook"] = lote(t, s.signer, 1, next, map[string][]service{"Company": {{"X/Issuance", "", other.cert}}})
		return s, next
	}

	s, _ := setup(t)
	if p, err := s.find(qeaaType, qtsp.cert); err != nil || p.Name != "QTSP" || p.CheckStatusSigner(certs(qtsp)) != nil {
		t.Errorf("a granted provider: %+v, %v", p, err)
	}
	// The same type may have two lists.
	if p, err := s.find(qeaaType, other.cert); err != nil || p.Name != "Company" {
		t.Errorf("the provider of the second list: %+v, %v", p, err)
	}
	if _, err := s.find(qeaaType, national.cert); !errors.Is(err, ErrNotTrusted) {
		t.Errorf("the signer of the list as provider: %v", err)
	}

	for name, change := range map[string]func(s *sandbox, next time.Time){
		"withdrawn": func(s *sandbox, next time.Time) {
			s.lists["/es"] = signedTL(t, national, 1, next, provides("QTSP", typeQEAA, "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn", qtsp.cert))
		},
		"qualified for something else": func(s *sandbox, next time.Time) {
			s.lists["/es"] = signedTL(t, national, 1, next, provides("QTSP", caQC, statusGranted, qtsp.cert))
		},
		"not signed by the member state": func(s *sandbox, next time.Time) {
			s.lists["/es"] = signedTL(t, other, 1, next, provides("QTSP", typeQEAA, statusGranted, qtsp.cert))
		},
		"a List of the Lists of nobody": func(s *sandbox, next time.Time) {
			s.lists["/lotl"] = signedTL(t, other, 1, next, points(s.base+"/es", national.cert))
		},
		"an expired list": func(s *sandbox, next time.Time) {
			s.lists["/es"] = signedTL(t, national, 1, s.clock.Add(-time.Hour), provides("QTSP", typeQEAA, statusGranted, qtsp.cert))
		},
		"no list": func(s *sandbox, next time.Time) { delete(s.lists, "/es") },
	} {
		s, next := setup(t)
		change(s, next)
		if p, err := s.find(qeaaType, qtsp.cert); err == nil {
			t.Errorf("%s: accepted as %q", name, p.Name)
		}
	}
}
