// Package tl builds and issues the trusted lists of qualified trust services:
// a national Trusted List and the List of the Lists (ETSI TS 119 612 V2.4.1,
// XML), signed with XAdES Baseline B.
package tl

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/beevik/etree"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/internal/xades"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/build"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/store"
)

// MimeType of a trusted list (TS 119 612 clause 6.1).
const MimeType = "application/vnd.etsi.tsl+xml"

// The names of the two lists, in their addresses and in the store.
const (
	NameLoTL = "lotl"
	prefix   = "tl-"
)

// Registered identifiers of TS 119 612, not locations.
const (
	ns           = "http://uri.etsi.org/02231/v2#"    // NOSONAR
	tag          = "http://uri.etsi.org/19612/TSLTag" // NOSONAR
	trstSvc      = "http://uri.etsi.org/TrstSvc/"     // NOSONAR
	list         = trstSvc + "TrustedList/"
	TypeQEAA     = trstSvc + "Svctype/EAA/Q"
	Granted      = list + "Svcstatus/granted"
	Withdrawn    = list + "Svcstatus/withdrawn"
	version      = "6"
	historyAll   = "65535"
	renewBefore  = 30 * 24 * time.Hour
	updateMonths = 6
)

// Signer is the key of the operator of one list.
type Signer struct {
	Key         crypto.Signer
	Certificate *x509.Certificate
}

// Publisher issues the two lists. A list has a new version when its content
// changes or its end is near, as the other lists of the service.
type Publisher struct {
	BaseURL  string
	Store    store.Store
	European model.SchemeOperator
	// National is the list of one member state.
	National model.NationalList
	// EuropeanSigner signs the List of the Lists, NationalSigner the national
	// one.
	EuropeanSigner, NationalSigner Signer
	Now                            func() time.Time
}

// Names returns the names of the lists.
func (p *Publisher) Names() []string {
	return []string{prefix + strings.ToLower(p.National.Operator.Territory), NameLoTL}
}

// Location is the address of a list.
func (p *Publisher) Location(name string) string {
	return strings.TrimRight(p.BaseURL, "/") + "/tl/" + name + ".xml"
}

// Once issues the lists that need a new version.
func (p *Publisher) Once(ctx context.Context) error {
	names := p.Names()
	return errors.Join(
		p.issue(ctx, names[0], p.NationalSigner, p.National.Providers, p.national),
		p.issue(ctx, names[1], p.EuropeanSigner, nil, p.lotl),
	)
}

// Run calls Once now and at every interval, until ctx ends.
func (p *Publisher) Run(ctx context.Context, interval time.Duration) {
	for {
		wait := interval
		if err := p.Once(ctx); err != nil {
			slog.ErrorContext(ctx, "trusted lists not issued", telemetry.ErrorAttrs("list_not_issued", err)...)
			wait = min(interval, 5*time.Minute)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Validate checks that each list is signed by its operator, and the providers.
func (p *Publisher) Validate() error {
	for op, signer := range map[*model.SchemeOperator]Signer{&p.European: p.EuropeanSigner, &p.National.Operator: p.NationalSigner} {
		if err := build.CheckSigner(signer.Certificate, op.Territory, op.Name); err != nil {
			return err
		}
	}
	for _, e := range p.National.Providers {
		if err := build.CheckStatusChanges(e, p.now()); err != nil {
			return err
		}
		if len(e.Services) == 0 || e.OrganizationIdentifier == "" || e.Country != p.National.Operator.Territory {
			return fmt.Errorf("tl: %q needs a service, an identifier and the country of the list", e.Name)
		}
		for _, s := range e.Services {
			org := s.Certificate.Subject.Organization
			if s.StatusStartingTime.IsZero() || len(org) != 1 || org[0] != e.Name || build.OrganizationIdentifier(s.Certificate) != e.OrganizationIdentifier {
				return fmt.Errorf("tl: service %q needs status_starting_time and a certificate of %q", s.Name, e.Name)
			}
		}
	}
	return nil
}

func (p *Publisher) now() time.Time {
	if p.Now != nil {
		return p.Now()
	}
	return time.Now()
}

// stamp is what changes in each version.
type stamp struct {
	sequence     int
	issued, next time.Time
	dates        model.StatusDates
}

func (p *Publisher) issue(ctx context.Context, name string, signer Signer, providers []model.EntityDef, build func(stamp) *etree.Element) error {
	now := p.now().UTC().Truncate(time.Second)
	hash, err := contentHash(build(stamp{}), signer.Certificate)
	if err != nil {
		return err
	}
	next := stamp{sequence: 1, issued: now, next: now.AddDate(0, updateMonths, 0)}
	latest, err := p.Store.Latest(ctx, name)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return err
	case latest.ContentHash == hash && latest.NextUpdate.Sub(now) >= renewBefore:
		return nil
	default:
		next.sequence = latest.Sequence + 1
	}
	published, err := store.StatusDates(ctx, p.Store, name)
	if err != nil {
		return err
	}
	if next.dates, err = model.StatusDates(published).Next(providers, now, next.sequence == 1); err != nil {
		return fmt.Errorf("list %q: %w", name, err)
	}

	unsigned, err := write(build(next))
	if err != nil {
		return err
	}
	signed, err := xades.Sign(build(next), signer.Key, signer.Certificate, now)
	if err != nil {
		return fmt.Errorf("list %q: %w", name, err)
	}
	if _, err := xades.Verify(signed, []*x509.Certificate{signer.Certificate}, now); err != nil {
		return fmt.Errorf("list %q: checking the signature: %w", name, err)
	}
	return p.Store.Add(ctx, store.Version{
		List: name, Sequence: next.sequence, IssuedAt: now, NextUpdate: next.next, ContentHash: hash, StatusDates: next.dates, JSON: unsigned, JWS: signed,
	})
}

func contentHash(root *etree.Element, signer *x509.Certificate) (string, error) {
	content, err := write(root)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append(content, signer.Raw...))
	return hex.EncodeToString(sum[:]), nil
}

func write(root *etree.Element) ([]byte, error) {
	doc := etree.NewDocument()
	doc.AddChild(root)
	return doc.WriteToBytes()
}

// national builds the Trusted List of the member state.
func (p *Publisher) national(s stamp) *etree.Element {
	op := p.National.Operator
	root, info := p.scheme(op, p.National.Title, list+"TSLType/EUgeneric", list+"StatusDetn/EUappropriate",
		[]string{list + "schemerules/EUcommon", list + "schemerules/" + op.Territory}, s)
	pointers(info, pointer{location: p.Location(NameLoTL), signer: p.EuropeanSigner.Certificate, operator: p.European, kind: list + "TSLType/EUlistofthelists", rules: list + "schemerules/EUlistofthelists"})
	dates(info, s, p.Location(p.Names()[0]))
	if len(p.National.Providers) > 0 {
		providers := root.CreateElement("TrustServiceProviderList")
		for _, e := range s.dates.Apply(p.National.Providers) {
			provider(providers, e)
		}
	}
	return root
}

// lotl builds the List of the Lists: its pointers have the certificate that
// signs each national list.
func (p *Publisher) lotl(s stamp) *etree.Element {
	root, info := p.scheme(p.European, "Sandbox List of the Lists (TEST)", list+"TSLType/EUlistofthelists", list+"StatusDetn/EUlistofthelists",
		[]string{list + "schemerules/EUlistofthelists"}, s)
	pointers(info,
		pointer{location: p.Location(NameLoTL), signer: p.EuropeanSigner.Certificate, operator: p.European, kind: list + "TSLType/EUlistofthelists", rules: list + "schemerules/EUlistofthelists"},
		pointer{location: p.Location(p.Names()[0]), signer: p.NationalSigner.Certificate, operator: p.National.Operator, kind: list + "TSLType/EUgeneric", rules: list + "schemerules/EUcommon"},
	)
	dates(info, s, p.Location(NameLoTL))
	return root
}

func (p *Publisher) scheme(op model.SchemeOperator, title, kind, status string, rules []string, s stamp) (root, info *etree.Element) {
	root = etree.NewElement("TrustServiceStatusList")
	root.CreateAttr("xmlns", ns)
	root.CreateAttr("Id", "tsl")
	root.CreateAttr("TSLTag", tag)
	info = root.CreateElement("SchemeInformation")
	text(info, "TSLVersionIdentifier", version)
	text(info, "TSLSequenceNumber", strconv.Itoa(s.sequence))
	text(info, "TSLType", kind)
	named(info, "SchemeOperatorName", "Name", op.Name)
	address(info.CreateElement("SchemeOperatorAddress"), op.Address, "mailto:"+op.Email, op.Website)
	named(info, "SchemeName", "Name", op.Territory+":"+title)
	named(info, "SchemeInformationURI", "URI", op.Website)
	text(info, "StatusDeterminationApproach", status)
	community := info.CreateElement("SchemeTypeCommunityRules")
	for _, r := range rules {
		inEnglish(community, "URI", r)
	}
	text(info, "SchemeTerritory", op.Territory)
	inEnglish(info.CreateElement("PolicyOrLegalNotice"), "TSLLegalNotice", op.PolicyNotes)
	text(info, "HistoricalInformationPeriod", historyAll)
	return root, info
}

func dates(info *etree.Element, s stamp, location string) {
	text(info, "ListIssueDateTime", date(s.issued))
	text(info.CreateElement("NextUpdate"), "dateTime", date(s.next))
	text(info.CreateElement("DistributionPoints"), "URI", location)
}

type pointer struct {
	location    string
	signer      *x509.Certificate
	operator    model.SchemeOperator
	kind, rules string
}

func pointers(info *etree.Element, to ...pointer) {
	all := info.CreateElement("PointersToOtherTSL")
	for _, p := range to {
		el := all.CreateElement("OtherTSLPointer")
		identity(el.CreateElement("ServiceDigitalIdentities"), p.signer)
		text(el, "TSLLocation", p.location)
		more := el.CreateElement("AdditionalInformation")
		text(more.CreateElement("OtherInformation"), "TSLType", p.kind)
		text(more.CreateElement("OtherInformation"), "SchemeTerritory", p.operator.Territory)
		mime := more.CreateElement("OtherInformation").CreateElement("ns3:MimeType")
		mime.CreateAttr("xmlns:ns3", "http://uri.etsi.org/02231/v2/additionaltypes#") // NOSONAR
		mime.SetText(MimeType)
		named(more.CreateElement("OtherInformation"), "SchemeOperatorName", "Name", p.operator.Name)
		named(more.CreateElement("OtherInformation"), "SchemeTypeCommunityRules", "URI", p.rules)
	}
}

func provider(parent *etree.Element, e model.EntityDef) {
	el := parent.CreateElement("TrustServiceProvider")
	info := el.CreateElement("TSPInformation")
	named(info, "TSPName", "Name", e.Name)
	named(info, "TSPTradeName", "Name", e.OrganizationIdentifier)
	address(info.CreateElement("TSPAddress"), e.Address, "mailto:"+e.Email)
	uris := info.CreateElement("TSPInformationURI")
	for _, u := range e.InformationURLs {
		inEnglish(uris, "URI", u)
	}
	services := el.CreateElement("TSPServices")
	for _, s := range e.Services {
		service := services.CreateElement("TSPService")
		var history *etree.Element
		for n, period := range e.Periods(s) {
			status := Granted
			if !period.Trusted {
				status = Withdrawn
			}
			if n == 0 {
				serviceInformation(service.CreateElement("ServiceInformation"), s, status, period.Since, true)
				continue
			}
			if history == nil {
				history = service.CreateElement("ServiceHistory")
			}
			serviceInformation(history.CreateElement("ServiceHistoryInstance"), s, status, period.Since, false)
		}
	}
}

// serviceInformation writes a service. Its history identifies the key without
// the certificate (clause 5.6.3).
func serviceInformation(el *etree.Element, s model.ServiceDef, status string, since time.Time, withCertificate bool) {
	text(el, "ServiceTypeIdentifier", TypeQEAA)
	named(el, "ServiceName", "Name", s.Name)
	if withCertificate {
		identity(el, s.Certificate)
	} else {
		id := el.CreateElement("ServiceDigitalIdentity")
		text(id.CreateElement("DigitalId"), "X509SubjectName", s.Certificate.Subject.String())
		text(id.CreateElement("DigitalId"), "X509SKI", base64.StdEncoding.EncodeToString(build.KeyIdentifier(s.Certificate)))
	}
	text(el, "ServiceStatus", status)
	text(el, "StatusStartingTime", date(since))
}

func identity(parent *etree.Element, c *x509.Certificate) {
	text(parent.CreateElement("ServiceDigitalIdentity").CreateElement("DigitalId"), "X509Certificate", base64.StdEncoding.EncodeToString(c.Raw))
}

func address(el *etree.Element, a model.Address, electronic ...string) {
	postal := el.CreateElement("PostalAddresses").CreateElement("PostalAddress")
	postal.CreateAttr("xml:lang", "en")
	text(postal, "StreetAddress", a.Street)
	text(postal, "Locality", a.Locality)
	if a.PostalCode != "" {
		text(postal, "PostalCode", a.PostalCode)
	}
	text(postal, "CountryName", a.Country)
	uris := el.CreateElement("ElectronicAddress")
	for _, u := range electronic {
		inEnglish(uris, "URI", u)
	}
}

func text(parent *etree.Element, name, value string) { parent.CreateElement(name).SetText(value) }

func named(parent *etree.Element, name, child, value string) {
	inEnglish(parent.CreateElement(name), child, value)
}

func inEnglish(parent *etree.Element, name, value string) {
	el := parent.CreateElement(name)
	el.CreateAttr("xml:lang", "en")
	el.SetText(value)
}

func date(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
