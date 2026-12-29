// Package build turns the definition of a list into a LoTE (ETSI TS 119 602),
// without sequence number and dates: package issuer sets them when it issues
// a version. The fixed values come from package profile.
package build

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/profile"
)

// MimeType of the pointers to other lists: a compact JWS. TS 119 602 Annex C
// registers no MIME type for it, so the media type of a JWS (RFC 7515,
// "application/jose") is used.
const MimeType = "application/jose"

const lang = "en"

// oidOrganizationIdentifier is the organizationIdentifier attribute (EN 319 412-1).
var oidOrganizationIdentifier = asn1.ObjectIdentifier{2, 5, 4, 97}

// Builder builds the lists of one scheme operator.
type Builder struct {
	baseURL  string
	operator model.SchemeOperator
	lists    []model.ListDef
}

// New checks the operator and every list, and returns a Builder. baseURL is
// where this service is published (no trailing slash needed).
func New(baseURL string, operator model.SchemeOperator, lists []model.ListDef) (*Builder, error) {
	b := &Builder{baseURL: strings.TrimRight(baseURL, "/"), operator: operator, lists: lists}
	if err := b.validate(); err != nil {
		return nil, err
	}
	return b, nil
}

// Lists returns the definitions, in order.
func (b *Builder) Lists() []model.ListDef { return b.lists }

// BaseURL is the public base URL without trailing slash.
func (b *Builder) BaseURL() string { return b.baseURL }

// Operator returns the scheme operator.
func (b *Builder) Operator() model.SchemeOperator { return b.operator }

// Location is the URL of the current signed version of a list.
func (b *Builder) Location(name string) string { return b.baseURL + "/lote/" + name }

func (b *Builder) validate() error {
	op := b.operator
	if op.Signer == nil {
		return fmt.Errorf("build: the scheme operator has no signer certificate")
	}
	if len(op.Territory) != 2 {
		return fmt.Errorf("build: scheme territory %q is not a two-letter code", op.Territory)
	}
	if err := CheckSigner(op.Signer, op.Territory, op.Name); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, def := range b.lists {
		if def.Name == "" || strings.ContainsAny(def.Name, "/. ") {
			return fmt.Errorf("build: invalid list name %q", def.Name)
		}
		if seen[def.Name] {
			return fmt.Errorf("build: duplicate list %q", def.Name)
		}
		seen[def.Name] = true
		if def.Kind != model.KindLoTEJSON {
			return fmt.Errorf("build: list %q: unsupported kind %q", def.Name, def.Kind)
		}
		p, err := profile.Get(def.Profile)
		if err != nil {
			return fmt.Errorf("build: list %q: %w", def.Name, err)
		}
		if p.ListOfLists && len(def.Entities) > 0 {
			return fmt.Errorf("build: list %q: a list of lists has no entities", def.Name)
		}
		if !p.ListOfLists && len(def.Entities) == 0 {
			return fmt.Errorf("build: list %q has no entities", def.Name)
		}
		for _, e := range def.Entities {
			if err := CheckEntity(p, e); err != nil {
				return fmt.Errorf("build: list %q: %w", def.Name, err)
			}
		}
	}
	return nil
}

// CheckSigner checks the rule of clause 6.8.0: the country and the
// organization of the signing certificate are the scheme territory and the
// scheme operator name.
func CheckSigner(cert *x509.Certificate, territory, operatorName string) error {
	if len(cert.Subject.Country) != 1 || cert.Subject.Country[0] != territory {
		return fmt.Errorf("build: signing certificate country %v is not the scheme territory %q", cert.Subject.Country, territory)
	}
	if len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] != operatorName {
		return fmt.Errorf("build: signing certificate organization %v is not the scheme operator name %q", cert.Subject.Organization, operatorName)
	}
	return nil
}

// CheckEntity checks an entity and its services. Every service certificate
// must name the entity: organizationName is the entity name and
// organizationIdentifier its registration number. An entity has one issuance
// service, at most one service of each kind, and only kinds of its profile.
func CheckEntity(p profile.Profile, e model.EntityDef) error {
	if e.Name == "" {
		return fmt.Errorf("entity %q: a name is required", e.Name)
	}
	if err := CheckStatusChanges(e, time.Now()); err != nil {
		return err
	}
	seen := map[model.ServiceKind]bool{}
	for _, s := range e.Services {
		if err := checkService(p, e, s); err != nil {
			return err
		}
		if seen[s.Kind] {
			return fmt.Errorf("entity %q: two %s services", e.Name, s.Kind)
		}
		seen[s.Kind] = true
	}
	if !seen[model.ServiceIssuance] {
		return fmt.Errorf("entity %q: needs an issuance service", e.Name)
	}
	if len(e.Country) != 2 {
		return fmt.Errorf("entity %q: country %q is not a two-letter code", e.Name, e.Country)
	}
	if p.TradeNameLaw && (!strings.HasPrefix(e.LawReference, "OJ:") || len(e.LawReference) < len("OJ:EU:x")) {
		return fmt.Errorf("entity %q: law reference %q is not an OJ: URI", e.Name, e.LawReference)
	}
	return nil
}

// CheckStatusChanges checks that the changes of e say when and why, that they
// can follow each other, and that none is after now: a list says what is, not
// what will be.
func CheckStatusChanges(e model.EntityDef, now time.Time) error {
	trusted := true
	var last model.StatusChange
	for _, c := range e.StatusChanges {
		switch {
		case c.Status != model.StatusSuspended && c.Status != model.StatusWithdrawn && c.Status != model.StatusReinstated:
			return fmt.Errorf("entity %q: unknown status %q", e.Name, c.Status)
		case c.Since.IsZero() || c.Reason == "":
			return fmt.Errorf("entity %q: the status %q needs since and reason", e.Name, c.Status)
		case c.Since.After(now):
			return fmt.Errorf("entity %q: %q starts in the future", e.Name, c.Status)
		case !c.Since.After(last.Since):
			return fmt.Errorf("entity %q: %q is not after the status before it", e.Name, c.Status)
		case last.Status == model.StatusWithdrawn:
			return fmt.Errorf("entity %q: withdrawn is for good: a new notification is a new entity", e.Name)
		case c.Status == last.Status || (trusted && c.Status == model.StatusReinstated):
			return fmt.Errorf("entity %q: %q changes nothing", e.Name, c.Status)
		}
		for _, s := range e.Services {
			// It started while the entity was not trusted.
			if !trusted && !s.StatusStartingTime.Before(last.Since) && s.StatusStartingTime.Before(c.Since) {
				return fmt.Errorf("entity %q, service %q: starts while the entity is %s", e.Name, s.Name, last.Status)
			}
		}
		last, trusted = c, c.Status == model.StatusReinstated
	}
	for _, s := range e.Services {
		if !trusted && !s.StatusStartingTime.Before(last.Since) {
			return fmt.Errorf("entity %q, service %q: starts while the entity is %s", e.Name, s.Name, last.Status)
		}
	}
	return nil
}

// KeyIdentifier is the SubjectKeyIdentifier of c, or a hash of its key.
func KeyIdentifier(c *x509.Certificate) []byte {
	if len(c.SubjectKeyId) > 0 {
		return c.SubjectKeyId
	}
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return sum[:20]
}

func checkService(p profile.Profile, e model.EntityDef, s model.ServiceDef) error {
	cert := s.Certificate
	if cert == nil || s.Name == "" {
		return fmt.Errorf("entity %q: every service needs a name and a certificate", e.Name)
	}
	if _, ok := p.ServiceTypes[s.Kind]; !ok {
		return fmt.Errorf("entity %q, service %q: profile %q has no service of type %q", e.Name, s.Name, p.ID, s.Kind)
	}
	if len(cert.Subject.Organization) != 1 || cert.Subject.Organization[0] != e.Name {
		return fmt.Errorf("entity %q, service %q: certificate organization %v does not match the entity name", e.Name, s.Name, cert.Subject.Organization)
	}
	if got := OrganizationIdentifier(cert); got != e.OrganizationIdentifier {
		return fmt.Errorf("entity %q, service %q: certificate organizationIdentifier %q does not match %q", e.Name, s.Name, got, e.OrganizationIdentifier)
	}
	if p.ServiceStatus != "" && s.StatusStartingTime.IsZero() {
		return fmt.Errorf("entity %q, service %q: the profile requires the service status starting time", e.Name, s.Name)
	}
	return nil
}

// OrganizationIdentifier returns the organizationIdentifier of the subject of
// cert, or "".
func OrganizationIdentifier(cert *x509.Certificate) string {
	for _, n := range cert.Subject.Names {
		if n.Type.Equal(oidOrganizationIdentifier) {
			if s, ok := n.Value.(string); ok {
				return s
			}
		}
	}
	return ""
}

// Build returns the content of the list named name, with the dates of dates for
// the changes of status that it has.
func (b *Builder) Build(name string, dates model.StatusDates) (model.LoTE, error) {
	def, ok := b.find(name)
	if !ok {
		return model.LoTE{}, fmt.Errorf("build: unknown list %q", name)
	}
	p, err := profile.Get(def.Profile)
	if err != nil {
		return model.LoTE{}, err
	}
	info, err := b.schemeInformation(def, p)
	if err != nil {
		return model.LoTE{}, err
	}
	lote := model.LoTE{ListAndSchemeInformation: info}
	for _, e := range dates.Apply(def.Entities) {
		if !e.Trusted() && p.ServiceStatus == "" {
			continue
		}
		lote.TrustedEntitiesList = append(lote.TrustedEntitiesList, trustedEntity(p, e))
	}
	return lote, nil
}

func (b *Builder) find(name string) (model.ListDef, bool) {
	for _, d := range b.lists {
		if d.Name == name {
			return d, true
		}
	}
	return model.ListDef{}, false
}

func (b *Builder) schemeInformation(def model.ListDef, p profile.Profile) (model.ListAndSchemeInformation, error) {
	op := b.operator
	info := model.ListAndSchemeInformation{
		LoTEVersionIdentifier: p.LoTEVersionIdentifier,
		LoTEType:              p.LoTEType,
		SchemeOperatorName:    []model.LangString{{Lang: lang, Value: op.Name}},
		SchemeOperatorAddress: &model.OperatorAddress{
			SchemeOperatorPostalAddress: []model.PostalAddress{postal(op.Address)},
			SchemeOperatorElectronicAddress: []model.LangURI{
				{Lang: lang, URIValue: mailto(op.Email)},
				{Lang: lang, URIValue: op.Website},
			},
		},
		SchemeName:                  []model.LangString{{Lang: lang, Value: op.Territory + ":" + def.Title}},
		SchemeInformationURI:        []model.LangURI{{Lang: lang, URIValue: b.baseURL + "/"}},
		StatusDeterminationApproach: p.StatusDeterminationApproach,
		SchemeTypeCommunityRules:    []model.LangURI{{Lang: lang, URIValue: p.SchemeTypeCommunityRules}},
		SchemeTerritory:             op.Territory,
		HistoricalInformationPeriod: p.HistoricalInformationPeriod,
		DistributionPoints:          []string{b.Location(def.Name)},
	}
	if op.PolicyNotes != "" {
		info.PolicyOrLegalNotice = []model.PolicyOrNotice{{LoTELegalNotice: op.PolicyNotes}}
	}
	if p.HistoryURI {
		info.SchemeInformationURI = append(info.SchemeInformationURI,
			model.LangURI{Lang: lang, URIValue: b.Location(def.Name) + "/history"})
	}
	switch {
	case p.SelfPointer:
		info.PointersToOtherLoTE = []model.OtherLoTEPointer{b.pointer(def.Name, p)}
	case p.ListOfLists:
		for _, other := range b.lists {
			if other.Name == def.Name {
				continue
			}
			otherProfile, err := profile.Get(other.Profile)
			if err != nil {
				return info, err
			}
			if otherProfile.ListOfLists {
				continue
			}
			info.PointersToOtherLoTE = append(info.PointersToOtherLoTE, b.pointer(other.Name, otherProfile))
		}
		if len(info.PointersToOtherLoTE) == 0 {
			return info, fmt.Errorf("build: list of lists %q has nothing to point to", def.Name)
		}
	}
	return info, nil
}

// pointer is the OtherLoTEPointer to the list name of profile p. The list
// signer is the issuer of every list.
func (b *Builder) pointer(name string, p profile.Profile) model.OtherLoTEPointer {
	return model.OtherLoTEPointer{
		LoTELocation:             b.Location(name),
		ServiceDigitalIdentities: []model.ServiceDigitalIdentity{{X509Certificates: []model.PKIObject{cert(b.operator.Signer)}}},
		LoTEQualifiers: []model.LoTEQualifier{{
			LoTEType:                 p.LoTEType,
			SchemeOperatorName:       []model.LangString{{Lang: lang, Value: b.operator.Name}},
			SchemeTypeCommunityRules: []model.LangURI{{Lang: lang, URIValue: p.SchemeTypeCommunityRules}},
			SchemeTerritory:          b.operator.Territory,
			MimeType:                 MimeType,
		}},
	}
}

func trustedEntity(p profile.Profile, e model.EntityDef) model.TrustedEntity {
	info := model.TrustedEntityInformation{
		TEName: []model.LangString{{Lang: lang, Value: e.Name}},
		TEAddress: model.TEAddress{
			TEPostalAddress:     []model.PostalAddress{postal(e.Address)},
			TEElectronicAddress: []model.LangURI{{Lang: lang, URIValue: mailto(e.Email)}, {Lang: lang, URIValue: e.Phone}},
		},
	}
	if e.OrganizationIdentifier != "" {
		info.TETradeName = append(info.TETradeName, model.LangString{Lang: lang, Value: e.OrganizationIdentifier})
	}
	if p.TradeNameLaw {
		info.TETradeName = append(info.TETradeName, model.LangString{Lang: lang, Value: e.LawReference})
	}
	for _, u := range e.InformationURLs {
		info.TEInformationURI = append(info.TEInformationURI, model.LangURI{Lang: lang, URIValue: u})
	}
	if cc := p.TEInformationURI(e.Country); cc != "" {
		u := model.LangURI{Lang: lang, URIValue: cc}
		if p.TEAddressCC {
			info.TEAddress.TEElectronicAddress = append(info.TEAddress.TEElectronicAddress, u)
		} else {
			info.TEInformationURI = append(info.TEInformationURI, u)
		}
	}
	te := model.TrustedEntity{TrustedEntityInformation: info}
	for _, s := range e.Services {
		svc := model.ServiceInformation{
			ServiceName:            []model.LangString{{Lang: lang, Value: s.Name}},
			ServiceDigitalIdentity: model.ServiceDigitalIdentity{X509Certificates: []model.PKIObject{cert(s.Certificate)}},
			ServiceTypeIdentifier:  p.ServiceTypes[s.Kind],
			ServiceStatus:          p.ServiceStatus,
		}
		entry := model.TrustedEntityService{ServiceInformation: svc}
		if p.ServiceStatus != "" {
			for n, period := range e.Periods(s) {
				at := svc
				if !period.Trusted {
					at.ServiceStatus = p.ServiceStatusWithdrawn
				}
				at.StatusStartingTime = &model.Time{Time: period.Since}
				if n == 0 {
					entry.ServiceInformation = at
					continue
				}
				// TS 119 602, table H.3: the key identifier, and no certificate.
				at.ServiceDigitalIdentity = model.ServiceDigitalIdentity{X509SKIs: []string{base64.StdEncoding.EncodeToString(KeyIdentifier(s.Certificate))}}
				entry.ServiceHistory = append(entry.ServiceHistory, at)
			}
		}
		te.TrustedEntityServices = append(te.TrustedEntityServices, entry)
	}
	return te
}

func cert(c *x509.Certificate) model.PKIObject {
	return model.PKIObject{Val: base64.StdEncoding.EncodeToString(c.Raw)}
}

func postal(a model.Address) model.PostalAddress {
	return model.PostalAddress{Lang: lang, StreetAddress: a.Street, Locality: a.Locality, PostalCode: a.PostalCode, Country: a.Country}
}

func mailto(addr string) string {
	if strings.HasPrefix(addr, "mailto:") {
		return addr
	}
	return "mailto:" + addr
}
