package tl

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"

	"github.com/fikua/fikua-ohvea/internal/xades"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/store"
)

func seal(t *testing.T, country, org, id string) Signer {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	subject := pkix.Name{Country: []string{country}, Organization: []string{org}, CommonName: org}
	if id != "" {
		subject.ExtraNames = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 97}, Value: id}}
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: subject, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return Signer{Key: private, Certificate: cert}
}

func publisher(t *testing.T) *Publisher {
	t.Helper()
	address := model.Address{Street: "No street", Locality: "Barcelona", PostalCode: "08001", Country: "ES"}
	operator := func(name, territory string) model.SchemeOperator {
		return model.SchemeOperator{Name: name, Territory: territory, Email: "a@example.org", Website: "https://example.org/", Address: address, PolicyNotes: "SIMULATION"}
	}
	p := &Publisher{
		BaseURL: "https://trust.example", Store: store.NewMemory(), European: operator("EU operator", "EU"),
		EuropeanSigner: seal(t, "EU", "EU operator", ""), NationalSigner: seal(t, "ES", "National operator", ""),
		National: model.NationalList{Title: "Test list", Operator: operator("National operator", "ES"), Providers: []model.EntityDef{{
			Name: "QTSP", OrganizationIdentifier: "VATES-B00000000", Country: "ES", Address: address, Email: "q@example.org", InformationURLs: []string{"https://q.example/"},
			Services: []model.ServiceDef{{Name: "QEAA", Certificate: seal(t, "ES", "QTSP", "VATES-B00000000").Certificate, StatusStartingTime: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}},
		}}},
	}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	return p
}

func latest(t *testing.T, p *Publisher, name string) store.Version {
	t.Helper()
	if err := p.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	v, err := p.Store.Latest(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestTheLists(t *testing.T) {
	p := publisher(t)
	national, lotl := latest(t, p, "tl-es"), latest(t, p, "lotl")
	if dir := os.Getenv("TL_OUT"); dir != "" { // to check them with the ETSI schema
		_ = os.WriteFile(dir+"/tl-es.xml", national.JWS, 0o600)
		_ = os.WriteFile(dir+"/lotl.xml", lotl.JWS, 0o600)
	}
	root, err := xades.Verify(national.JWS, []*x509.Certificate{p.NationalSigner.Certificate}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	service := root.FindElement("//TSPService/ServiceInformation")
	if service.SelectElement("ServiceTypeIdentifier").Text() != TypeQEAA || service.SelectElement("ServiceStatus").Text() != Granted {
		t.Errorf("service = %v", service)
	}
	root, err = xades.Verify(lotl.JWS, []*x509.Certificate{p.EuropeanSigner.Certificate}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if n := len(root.FindElements("//OtherTSLPointer")); n != 2 {
		t.Errorf("%d pointers, want the list itself and the national one", n)
	}
}

func TestNewVersionOnlyWhenNeeded(t *testing.T) {
	p := publisher(t)
	now := time.Now()
	p.Now = func() time.Time { return now }
	if v := latest(t, p, "tl-es"); v.Sequence != 1 {
		t.Fatalf("sequence = %d", v.Sequence)
	}
	if v := latest(t, p, "tl-es"); v.Sequence != 1 {
		t.Errorf("nothing changed, and the sequence is %d", v.Sequence)
	}
	now = now.AddDate(0, 5, 10)
	if v := latest(t, p, "tl-es"); v.Sequence != 2 {
		t.Errorf("the end is near, and the sequence is %d", v.Sequence)
	}
	at := now
	next := func(status string) {
		at = at.Add(24 * time.Hour)
		now = at
		e := &p.National.Providers[0]
		e.StatusChanges = append(e.StatusChanges, model.StatusChange{Status: status, Since: at, Reason: "test"})
	}
	next(model.StatusSuspended)
	if v := latest(t, p, "tl-es"); v.Sequence != 3 || strings.Join(statuses(t, v), " ") != Withdrawn+" "+Granted {
		t.Errorf("suspended: sequence %d, %v", v.Sequence, statuses(t, v))
	}
	next(model.StatusReinstated)
	if v := latest(t, p, "tl-es"); v.Sequence != 4 || strings.Join(statuses(t, v), " ") != Granted+" "+Withdrawn+" "+Granted {
		t.Errorf("reinstated: sequence %d, %v", v.Sequence, statuses(t, v))
	}
}

// statuses of the service of v, from now to the past.
func statuses(t *testing.T, v store.Version) []string {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(v.JWS); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, path := range []string{"//TSPService/ServiceInformation/ServiceStatus", "//ServiceHistoryInstance/ServiceStatus"} {
		for _, el := range doc.FindElements(path) {
			out = append(out, el.Text())
		}
	}
	return out
}

func TestValidateRefuses(t *testing.T) {
	for name, change := range map[string]func(*Publisher){
		"the signer of another operator": func(p *Publisher) { p.NationalSigner = p.EuropeanSigner },
		"a provider with another name":   func(p *Publisher) { p.National.Providers[0].Name = "Other" },
		"a provider of another country":  func(p *Publisher) { p.National.Providers[0].Country = "FR" },
		"a suspension without a date": func(p *Publisher) {
			p.National.Providers[0].StatusChanges = []model.StatusChange{{Status: model.StatusSuspended}}
		},
		"a provider without services":       func(p *Publisher) { p.National.Providers[0].Services = nil },
		"a service without a starting time": func(p *Publisher) { p.National.Providers[0].Services[0].StatusStartingTime = time.Time{} },
	} {
		p := publisher(t)
		change(p)
		if p.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// starts are the StatusStartingTime of the service of v, from now to the past.
func starts(t *testing.T, v store.Version) (out []string) {
	t.Helper()
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(v.JWS); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"//TSPService/ServiceInformation/StatusStartingTime", "//ServiceHistoryInstance/StatusStartingTime"} {
		for _, el := range doc.FindElements(path) {
			out = append(out, el.Text())
		}
	}
	return out
}

// TS 119 612, 5.5.5: a status does not start before the list that says it.
func TestAStatusStartsWithItsVersion(t *testing.T) {
	p := publisher(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.Now = func() time.Time { return now }
	latest(t, p, "tl-es")
	now = now.Add(48 * time.Hour)
	p.National.Providers[0].StatusChanges = []model.StatusChange{{Status: model.StatusSuspended, Since: now.Add(-49 * time.Hour), Reason: "breach"}}
	want := now.Format(time.RFC3339) + " 2026-01-01T00:00:00Z"
	if v := latest(t, p, "tl-es"); v.Sequence != 2 || strings.Join(starts(t, v), " ") != want {
		t.Errorf("version %d: %v", v.Sequence, starts(t, v))
	}
	now = now.AddDate(0, 5, 10)
	if v := latest(t, p, "tl-es"); v.Sequence != 3 || strings.Join(starts(t, v), " ") != want {
		t.Errorf("a renewal changes the date: version %d, %v", v.Sequence, starts(t, v))
	}
}

// Clause 5.6.3: the history names the key, and has no certificate.
func TestTheHistoryHasNoCertificate(t *testing.T) {
	p := publisher(t)
	p.National.Providers[0].StatusChanges = []model.StatusChange{{Status: model.StatusSuspended, Since: time.Now().Add(-time.Minute), Reason: "breach"}}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(latest(t, p, "tl-es").JWS); err != nil {
		t.Fatal(err)
	}
	history := doc.FindElement("//ServiceHistoryInstance")
	if history == nil || history.FindElement(".//X509Certificate") != nil || history.FindElement(".//X509SKI") == nil || history.FindElement(".//X509SubjectName") == nil {
		t.Errorf("%v", history)
	}
	if doc.FindElement("//TSPService/ServiceInformation//X509Certificate") == nil {
		t.Error("the current status has no certificate")
	}
}

// The first version of a list changes nothing that others validated.
func TestTheFirstVersionKeepsTheDates(t *testing.T) {
	p := publisher(t)
	since := time.Now().UTC().Truncate(time.Second).Add(-72 * time.Hour)
	p.National.Providers[0].StatusChanges = []model.StatusChange{{Status: model.StatusSuspended, Since: since, Reason: "breach"}}
	if got := starts(t, latest(t, p, "tl-es")); len(got) != 2 || got[0] != since.Format(time.RFC3339) {
		t.Errorf("%v", got)
	}
}

// A program that did not keep the dates wrote a version (a rollback).
func TestTheDatesStayAfterARollback(t *testing.T) {
	p := publisher(t)
	now := time.Now().UTC().Truncate(time.Second)
	p.Now = func() time.Time { return now }
	latest(t, p, "tl-es")
	now = now.Add(48 * time.Hour)
	e := &p.National.Providers[0]
	e.StatusChanges = []model.StatusChange{{Status: model.StatusSuspended, Since: now.Add(-24 * time.Hour), Reason: "test"}}
	v := latest(t, p, "tl-es")
	published := starts(t, v)
	v.Sequence, v.StatusDates = v.Sequence+1, nil
	if err := p.Store.Add(t.Context(), v); err != nil {
		t.Fatal(err)
	}
	now = now.AddDate(0, 5, 10)
	if after := latest(t, p, "tl-es"); after.Sequence != v.Sequence+1 || !slices.Equal(starts(t, after), published) {
		t.Errorf("version %d: %v, and it was %v", after.Sequence, starts(t, after), published)
	}
}
