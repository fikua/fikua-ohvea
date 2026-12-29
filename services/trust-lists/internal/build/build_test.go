package build_test

import (
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/fikua/fikua-ohvea/services/trust-lists/data"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/build"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/profile"
)

const base = "https://ohvea-trust.example"

func catalog(t *testing.T) build.Catalog {
	t.Helper()
	cat, err := build.LoadYAML(data.FS, data.ListsFile)
	if err != nil {
		t.Fatal(err)
	}
	return cat
}

func builder(t *testing.T) *build.Builder {
	t.Helper()
	cat := catalog(t)
	b, err := build.New(base, cat.Operator, cat.Lists)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestEveryListIsDefinedAndBuilds(t *testing.T) {
	b := builder(t)
	want := []string{"pid-providers", "pub-eaa-providers", "wallet-providers", "access-certificate-providers",
		"registration-certificate-providers", "lists"}
	var got []string
	for _, d := range b.Lists() {
		got = append(got, d.Name)
		if _, err := b.Build(d.Name, nil); err != nil {
			t.Errorf("%s: %v", d.Name, err)
		}
	}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("lists = %v, want %v", got, want)
	}
	if _, err := b.Build("nope", nil); err == nil {
		t.Error("an unknown list builds")
	}
}

// The fixed values of Annexes D to H of TS 119 602 V1.1.1.
func TestAnnexFixedValues(t *testing.T) {
	const etsi = "http://uri.etsi.org/19602"
	tests := []struct {
		list, loteType, status, rules, service, ccURI string
		historyLink                                   bool
	}{
		{"pid-providers", etsi + "/LoTEType/EUPIDProvidersList", etsi + "/PIDProvidersList/StatusDetn/EU",
			etsi + "/PIDProviders/schemerules/EU", etsi + "/SvcType/PID/Issuance", etsi + "/ListOfTrustedEntities/PIDProvider/ES", true},
		{"wallet-providers", etsi + "/LoTEType/EUWalletProvidersList", etsi + "/WalletProvidersList/StatusDetn/EU",
			etsi + "/WalletProvidersList/schemerules/EU", etsi + "/SvcType/WalletSolution/Issuance", etsi + "/ListOfTrustedEntities/WalletProvider/ES", true},
		{"access-certificate-providers", etsi + "/LoTEType/EUWRPACProvidersList", etsi + "/WRPACProvidersList/StatusDetn/EU",
			etsi + "/WRPACProvidersList/schemerules/EU", etsi + "/SvcType/WRPAC/Issuance", etsi + "/ListOfTrustedEntities/WRPACProvider/ES", true},
		{"registration-certificate-providers", etsi + "/LoTEType/EUWRPRCProvidersList", etsi + "/WRPRCrovidersList/StatusDetn/EU",
			etsi + "/WRPRCProvidersList/schemerules/EU", etsi + "/SvcType/WRPRC/Issuance", etsi + "/ListOfTrustedEntities/WRPRCProvider/ES", true},
	}
	b := builder(t)
	for _, tc := range tests {
		t.Run(tc.list, func(t *testing.T) {
			l, err := b.Build(tc.list, nil)
			if err != nil {
				t.Fatal(err)
			}
			info := l.ListAndSchemeInformation
			if info.LoTEVersionIdentifier != 1 || info.LoTEType != tc.loteType ||
				info.StatusDeterminationApproach != tc.status || info.SchemeTerritory != "EU" {
				t.Errorf("scheme information = %+v", info)
			}
			if len(info.SchemeTypeCommunityRules) != 1 || info.SchemeTypeCommunityRules[0].URIValue != tc.rules {
				t.Errorf("rules = %+v", info.SchemeTypeCommunityRules)
			}
			if info.HistoricalInformationPeriod != nil {
				t.Error("HistoricalInformationPeriod is present")
			}
			if len(info.PolicyOrLegalNotice) != 1 || info.PolicyOrLegalNotice[0].LoTELegalNotice == "" {
				t.Error("no legal notice")
			}
			// Scheme information URIs: the information and the history.
			var uris []string
			for _, u := range info.SchemeInformationURI {
				uris = append(uris, u.URIValue)
			}
			if strings.Join(uris, " ") != base+"/ "+base+"/lote/"+tc.list+"/history" {
				t.Errorf("SchemeInformationURI = %v", uris)
			}
			if got := info.DistributionPoints; len(got) != 1 || got[0] != base+"/lote/"+tc.list {
				t.Errorf("DistributionPoints = %v", got)
			}
			// The pointer to the list itself.
			if len(info.PointersToOtherLoTE) != 1 {
				t.Fatalf("pointers = %d, want 1", len(info.PointersToOtherLoTE))
			}
			p := info.PointersToOtherLoTE[0]
			if p.LoTELocation != base+"/lote/"+tc.list || p.LoTEQualifiers[0].LoTEType != tc.loteType ||
				p.LoTEQualifiers[0].MimeType != "application/jose" {
				t.Errorf("self pointer = %+v", p)
			}
			// Exactly one entity. Its first service issues; no service has a status.
			if len(l.TrustedEntitiesList) != 1 || len(l.TrustedEntitiesList[0].TrustedEntityServices) == 0 {
				t.Fatalf("entities = %+v", l.TrustedEntitiesList)
			}
			te := l.TrustedEntitiesList[0].TrustedEntityInformation
			for i, s := range l.TrustedEntitiesList[0].TrustedEntityServices {
				svc := s.ServiceInformation
				want := tc.service
				if i > 0 {
					want = strings.TrimSuffix(tc.service, "/Issuance") + "/Revocation"
				}
				if svc.ServiceTypeIdentifier != want || svc.ServiceStatus != "" || svc.StatusStartingTime != nil {
					t.Errorf("service %d = %+v", i, svc)
				}
			}
			if len(te.TETradeName) != 1 || !strings.HasPrefix(te.TETradeName[0].Value, "NTRES-") {
				// The access CA has no organizationIdentifier.
				if tc.list != "access-certificate-providers" || len(te.TETradeName) != 0 {
					t.Errorf("trade name = %+v", te.TETradeName)
				}
			}
			last := te.TEInformationURI[len(te.TEInformationURI)-1].URIValue
			if tc.ccURI != "" && last != tc.ccURI {
				t.Errorf("last TEInformationURI = %q, want %q", last, tc.ccURI)
			}
			if tc.ccURI == "" && strings.Contains(last, "uri.etsi.org") {
				t.Errorf("a list of our own carries an ETSI member state URI: %q", last)
			}
		})
	}
}

// Annex H differs from the others: it keeps history and the service status, has
// no pointers and puts the member state URI in the TE address.
func TestPubEAAProfile(t *testing.T) {
	l, err := builder(t).Build("pub-eaa-providers", nil)
	if err != nil {
		t.Fatal(err)
	}
	info := l.ListAndSchemeInformation
	const etsi = "http://uri.etsi.org/19602"
	if info.LoTEType != etsi+"/LoTEType/EUPubEAAProvidersList" ||
		info.StatusDeterminationApproach != etsi+"/PubEAAProvidersList/StatusDetn/EU" ||
		info.SchemeTypeCommunityRules[0].URIValue != etsi+"/PubEAAProvidersList/schemerules/EU" {
		t.Errorf("scheme information = %+v", info)
	}
	if info.HistoricalInformationPeriod == nil || *info.HistoricalInformationPeriod != 65535 {
		t.Error("HistoricalInformationPeriod is not 65535")
	}
	if len(info.PointersToOtherLoTE) != 0 {
		t.Error("the list has pointers")
	}
	if len(info.SchemeInformationURI) != 1 {
		t.Errorf("SchemeInformationURI = %+v", info.SchemeInformationURI)
	}
	te := l.TrustedEntitiesList[0].TrustedEntityInformation
	if len(te.TETradeName) != 2 || te.TETradeName[0].Value != "NTRES-SANDBOXPUBEAA" || !strings.HasPrefix(te.TETradeName[1].Value, "OJ:ES") {
		t.Errorf("trade name = %+v", te.TETradeName)
	}
	addr := te.TEAddress.TEElectronicAddress
	if addr[len(addr)-1].URIValue != etsi+"/ListOfTrustedEntities/PubEAAProvider/ES" {
		t.Errorf("TE electronic address = %+v", addr)
	}
	svc := l.TrustedEntitiesList[0].TrustedEntityServices[0].ServiceInformation
	if svc.ServiceTypeIdentifier != etsi+"/SvcType/PubEAA/Issuance" ||
		svc.ServiceStatus != etsi+"/PubEAAProvidersList/SvcStatus/notified" || svc.StatusStartingTime == nil {
		t.Errorf("service = %+v", svc)
	}
}

func TestListOfListsPointsToEveryList(t *testing.T) {
	b := builder(t)
	l, err := b.Build("lists", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.TrustedEntitiesList) != 0 {
		t.Error("the list of lists has entities")
	}
	info := l.ListAndSchemeInformation
	if info.LoTEType != "https://ohvea-trust.fikua.com/lote-type/list-of-lotes" {
		t.Errorf("LoTEType = %q", info.LoTEType)
	}
	signer := base64.StdEncoding.EncodeToString(b.Operator().Signer.Raw)
	got := map[string]model.OtherLoTEPointer{}
	for _, p := range info.PointersToOtherLoTE {
		got[p.LoTELocation] = p
	}
	for _, d := range b.Lists() {
		if d.Name == "lists" {
			continue
		}
		p, ok := got[base+"/lote/"+d.Name]
		if !ok {
			t.Errorf("no pointer to %s", d.Name)
			continue
		}
		prof, _ := profile.Get(d.Profile)
		if p.LoTEQualifiers[0].LoTEType != prof.LoTEType {
			t.Errorf("%s: qualifier LoTEType = %q", d.Name, p.LoTEQualifiers[0].LoTEType)
		}
		if len(p.ServiceDigitalIdentities) != 1 || p.ServiceDigitalIdentities[0].X509Certificates[0].Val != signer {
			t.Errorf("%s: the digital identity is not the list signer certificate", d.Name)
		}
	}
	if len(got) != len(b.Lists())-1 {
		t.Errorf("%d pointers for %d lists", len(got), len(b.Lists())-1)
	}
}

func TestContentHashIgnoresDatesAndSequence(t *testing.T) {
	b := builder(t)
	l, _ := b.Build("pid-providers", nil)
	h1, err := l.ContentHash()
	if err != nil {
		t.Fatal(err)
	}
	l.ListAndSchemeInformation.LoTESequenceNumber = 7
	l.ListAndSchemeInformation.ListIssueDateTime = model.Time{Time: l.ListAndSchemeInformation.ListIssueDateTime.Add(1e9)}
	if h2, _ := l.ContentHash(); h1 != h2 {
		t.Error("the hash depends on the sequence or the dates")
	}
	l.TrustedEntitiesList[0].TrustedEntityInformation.TEName[0].Value = "Other"
	if h3, _ := l.ContentHash(); h1 == h3 {
		t.Error("the hash ignores the entity")
	}
}

func TestEntityMustMatchItsCertificate(t *testing.T) {
	tests := map[string]func(d *model.ListDef){
		"name":                    func(d *model.ListDef) { d.Entities[0].Name = "Somebody Else (TEST)" },
		"organization identifier": func(d *model.ListDef) { d.Entities[0].OrganizationIdentifier = "NTRES-OTHER" },
		"missing identifier":      func(d *model.ListDef) { d.Entities[0].OrganizationIdentifier = "" },
		"no certificate":          func(d *model.ListDef) { d.Entities[0].Services[0].Certificate = nil },
		"country":                 func(d *model.ListDef) { d.Entities[0].Country = "ESP" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			cat := catalog(t)
			mutate(&cat.Lists[0])
			if _, err := build.New(base, cat.Operator, cat.Lists); err == nil {
				t.Fatal("the mismatch was accepted")
			}
		})
	}
}

// TestRevocationServices: the lists say which certificate signs the validity
// status information (ARF 3.0 PPNot_03a, WPNot_03a, RPACANot_03b). Every entity
// signs it with the certificate of its issuance service.
func TestRevocationServices(t *testing.T) {
	const etsi = "http://uri.etsi.org/19602/SvcType/"
	b := builder(t)
	for list, kind := range map[string]string{"pid-providers": "PID", "access-certificate-providers": "WRPAC", "wallet-providers": "WalletSolution",
		"registration-certificate-providers": "WRPRC"} {
		l, err := b.Build(list, nil)
		if err != nil {
			t.Fatal(err)
		}
		svcs := l.TrustedEntitiesList[0].TrustedEntityServices
		if len(svcs) != 2 {
			t.Fatalf("%s: %d services, want issuance and revocation", list, len(svcs))
		}
		iss, rev := svcs[0].ServiceInformation, svcs[1].ServiceInformation
		if iss.ServiceTypeIdentifier != etsi+kind+"/Issuance" || rev.ServiceTypeIdentifier != etsi+kind+"/Revocation" {
			t.Errorf("%s: types %q, %q", list, iss.ServiceTypeIdentifier, rev.ServiceTypeIdentifier)
		}
		if rev.ServiceDigitalIdentity.X509Certificates[0].Val != iss.ServiceDigitalIdentity.X509Certificates[0].Val {
			t.Errorf("%s: the revocation service has another certificate", list)
		}
	}
}

func TestServicesAreChecked(t *testing.T) {
	second := func(e *model.EntityDef) model.ServiceDef { s := e.Services[0]; s.Name = "Other"; return s }
	tests := map[string]struct {
		list   string
		mutate func(e *model.EntityDef)
	}{
		"no issuance": {"pid-providers", func(e *model.EntityDef) { e.Services = e.Services[1:] }},
		"two issuance": {"wallet-providers", func(e *model.EntityDef) {
			e.Services = append(e.Services, second(e))
		}},
		"unknown kind": {"wallet-providers", func(e *model.EntityDef) {
			s := second(e)
			s.Kind = "validation"
			e.Services = append(e.Services, s)
		}},
		"other organization": {"pid-providers", func(e *model.EntityDef) {
			e.Services[1].Certificate = e.Services[0].Certificate
			e.Services[0].Certificate = mustCatalogCert(t, "wallet-providers")
		}},
		"no services": {"pid-providers", func(e *model.EntityDef) { e.Services = nil }},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			cat := catalog(t)
			for i := range cat.Lists {
				if cat.Lists[i].Name == tc.list {
					tc.mutate(&cat.Lists[i].Entities[0])
				}
			}
			if _, err := build.New(base, cat.Operator, cat.Lists); err == nil {
				t.Error("accepted")
			}
		})
	}
	t.Run("revocation in a profile without it", func(t *testing.T) {
		p, err := profile.Get("rulebook-eaa-providers")
		if err != nil {
			t.Fatal(err)
		}
		cat := catalog(t)
		e := cat.Lists[0].Entities[0]
		e.Services = []model.ServiceDef{e.Services[1]}
		e.Services[0].Kind = model.ServiceIssuance
		e.Services = append(e.Services, model.ServiceDef{Kind: model.ServiceRevocation, Name: "CRL", Certificate: e.Services[0].Certificate})
		if err := build.CheckEntity(p, e); err == nil {
			t.Error("accepted")
		}
	})
}

// mustCatalogCert is the issuance certificate of the first entity of list.
func mustCatalogCert(t *testing.T, list string) *x509.Certificate {
	t.Helper()
	for _, l := range catalog(t).Lists {
		if l.Name == list {
			return l.Entities[0].Services[0].Certificate
		}
	}
	t.Fatalf("no list %q", list)
	return nil
}

func TestPubEAAEntityNeedsLawAndStatusTime(t *testing.T) {
	for name, mutate := range map[string]func(e *model.EntityDef){
		"law":  func(e *model.EntityDef) { e.LawReference = "ES:law" },
		"time": func(e *model.EntityDef) { e.Services[0].StatusStartingTime = time.Time{} },
	} {
		t.Run(name, func(t *testing.T) {
			cat := catalog(t)
			for i := range cat.Lists {
				if cat.Lists[i].Name == "pub-eaa-providers" {
					mutate(&cat.Lists[i].Entities[0])
				}
			}
			if _, err := build.New(base, cat.Operator, cat.Lists); err == nil {
				t.Error("accepted")
			}
		})
	}
}

func TestListDefinitionsAreChecked(t *testing.T) {
	tests := map[string]func(c *build.Catalog){
		"unknown profile":  func(c *build.Catalog) { c.Lists[0].Profile = "nope" },
		"unknown kind":     func(c *build.Catalog) { c.Lists[0].Kind = "tl-xml" },
		"duplicate name":   func(c *build.Catalog) { c.Lists[1].Name = c.Lists[0].Name },
		"bad name":         func(c *build.Catalog) { c.Lists[0].Name = "a/b" },
		"no entities":      func(c *build.Catalog) { c.Lists[0].Entities = nil },
		"entities in lols": func(c *build.Catalog) { c.Lists[len(c.Lists)-1].Entities = c.Lists[0].Entities },
		"signer country":   func(c *build.Catalog) { c.Operator.Territory = "ES" },
		"signer org":       func(c *build.Catalog) { c.Operator.Name = "Other Operator" },
		"no signer":        func(c *build.Catalog) { c.Operator.Signer = nil },
		"territory":        func(c *build.Catalog) { c.Operator.Territory = "EUR" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			cat := catalog(t)
			mutate(&cat)
			if _, err := build.New(base, cat.Operator, cat.Lists); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestLoadYAMLFailures(t *testing.T) {
	good, err := data.FS.ReadFile(data.ListsFile)
	if err != nil {
		t.Fatal(err)
	}
	pem, _ := data.FS.ReadFile("certs/list-signer.pem")
	tests := map[string]fstest.MapFS{
		"no file":             {},
		"bad yaml":            {"lists.yaml": {Data: []byte("lists: [")}},
		"unknown field":       {"lists.yaml": {Data: append([]byte("surprise: 1\n"), good...)}},
		"no signer file":      {"lists.yaml": {Data: good}},
		"not a certificate":   {"lists.yaml": {Data: good}, "certs/list-signer.pem": {Data: []byte("nope")}},
		"entity cert missing": {"lists.yaml": {Data: good}, "certs/list-signer.pem": {Data: pem}},
	}
	for name, fsys := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := build.LoadYAML(fsys, "lists.yaml"); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
