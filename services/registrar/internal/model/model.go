// Package model holds the data of the register: the classes of TS5 1.6.1
// ("Common formats and API for Relying Party registration information"),
// clause 2, with its JSON names. register.yaml uses the same names.
package model

import "time"

// Status of a registered service.
const (
	StatusActive    = "active"
	StatusSuspended = "suspended"
	StatusRevoked   = "revoked"
)

// Entitlements of a service (ETSI TS 119 475) that this register knows by name.
const (
	EntitlementPrefix          = "https://uri.etsi.org/19475/Entitlement/"
	EntitlementServiceProvider = EntitlementPrefix + "Service_Provider"
	EntitlementPIDProvider     = EntitlementPrefix + "PID_Provider"
	EntitlementQEAAProvider    = EntitlementPrefix + "QEAA_Provider"
	EntitlementNonQEAAProvider = EntitlementPrefix + "Non_Q_EAA_Provider"
	EntitlementPubEAAProvider  = EntitlementPrefix + "PUB_EAA_Provider"
)

// Policy types (TS2) that the checks use.
const PolicyPrivacyStatement = "http://data.europa.eu/eudi/policy/privacy-statement" // NOSONAR: a registered URI (identifier), not a location

// ProviderType of every entity of the register (TS2, clause 2.2).
const ProviderType = "WalletRelyingParty"

// Credential formats of OpenID4VP 1.0, Appendix B.
const (
	FormatSDJWT = "dc+sd-jwt"
	FormatMDoc  = "mso_mdoc"
)

// WalletRelyingParty is a registered entity (clause 2.1), with what it
// inherits from Provider and LegalEntity (TS2).
type WalletRelyingParty struct {
	ProviderType string       `json:"providerType" yaml:"-"`
	LegalPerson  LegalPerson  `json:"legalPerson" yaml:"legalPerson"`
	Identifier   []Identifier `json:"identifier" yaml:"identifier"`
	Country      string       `json:"country" yaml:"country"`
	// PostalAddress is registered and never published (TS5, clause 3.1.1).
	PostalAddress        []string             `json:"-" yaml:"postalAddress"`
	Email                []string             `json:"email,omitempty" yaml:"email"`
	Phone                []string             `json:"phone,omitempty" yaml:"phone"`
	InfoURI              []string             `json:"infoURI,omitempty" yaml:"infoURI"`
	Policy               []Policy             `json:"policy" yaml:"policy"`
	TradeName            string               `json:"tradeName,omitempty" yaml:"tradeName"`
	IsPSB                *bool                `json:"isPSB" yaml:"isPSB"`
	SupervisoryAuthority SupervisoryAuthority `json:"supervisoryAuthority" yaml:"supervisoryAuthority"`
	RegistryURI          string               `json:"registryURI" yaml:"-"`
	CreatedAt            time.Time            `json:"createdAt" yaml:"createdAt"`
	RevokedAt            *time.Time           `json:"revokedAt,omitempty" yaml:"revokedAt"`
	Services             []Service            `json:"services" yaml:"services"`
}

// ID is the identifier of the certificates of the entity: the first one.
func (w WalletRelyingParty) ID() string { return w.Identifier[0].Identifier }

// HasIdentifier says whether id is one of the identifiers of the entity.
func (w WalletRelyingParty) HasIdentifier(id string) bool {
	for _, i := range w.Identifier {
		if i.Identifier == id {
			return true
		}
	}
	return false
}

// WithServices returns a copy of the entity with only these services.
func (w WalletRelyingParty) WithServices(services ...Service) WalletRelyingParty {
	w.Services = services
	return w
}

// Service is one registered service (clause 2.4.1).
type Service struct {
	ServiceTradeName     string                `json:"serviceTradeName" yaml:"serviceTradeName"`
	ServiceIdentifier    string                `json:"serviceIdentifier" yaml:"serviceIdentifier"`
	SupportURI           string                `json:"supportURI,omitempty" yaml:"supportURI"`
	Email                string                `json:"email,omitempty" yaml:"email"`
	Phone                string                `json:"phone,omitempty" yaml:"phone"`
	SrvDescription       []MultiLangString     `json:"srvDescription" yaml:"srvDescription"`
	IntendedUses         []IntendedUse         `json:"intendedUses,omitempty" yaml:"intendedUses"`
	Entitlements         []string              `json:"entitlements,omitempty" yaml:"entitlements"`
	SubEntitlements      []string              `json:"subEntitlements,omitempty" yaml:"subEntitlements"`
	ProvidesAttestations []ProvidedAttestation `json:"providesAttestations,omitempty" yaml:"providesAttestations"`
	IssuerPolicies       []Policy              `json:"issuerPolicies,omitempty" yaml:"issuerPolicies"`
	UsesIntermediaries   []ServiceReference    `json:"usesIntermediaries,omitempty" yaml:"usesIntermediaries"`
	IsIntermediary       *bool                 `json:"isIntermediary" yaml:"isIntermediary"`
	ServedWRPServices    []ServiceReference    `json:"servedWRPServices,omitempty" yaml:"servedWRPServices"`
	Status               string                `json:"status" yaml:"status"`
	CreatedAt            time.Time             `json:"createdAt" yaml:"createdAt"`
	SuspendedAt          *time.Time            `json:"suspendedAt,omitempty" yaml:"suspendedAt"`
	RevokedAt            *time.Time            `json:"revokedAt,omitempty" yaml:"revokedAt"`
}

// IntendedUse is what a service asks for and why (clause 2.4.4).
type IntendedUse struct {
	Purpose               []MultiLangString `json:"purpose" yaml:"purpose"`
	PrivacyPolicy         []Policy          `json:"privacyPolicy" yaml:"privacyPolicy"`
	IntendedUseIdentifier string            `json:"intendedUseIdentifier" yaml:"intendedUseIdentifier"`
	CreatedAt             time.Time         `json:"createdAt" yaml:"createdAt"`
	RevokedAt             *time.Time        `json:"revokedAt,omitempty" yaml:"revokedAt"`
	Credentials           []Credential      `json:"credentials" yaml:"credentials"`
}

// Credential is an attestation that an intended use may request (clause 2.4.5).
type Credential struct {
	Format string   `json:"format" yaml:"format"`
	Meta   MetaType `json:"meta" yaml:"meta"`
	Claims []Claim  `json:"claims" yaml:"claims"`
}

// MetaType has exactly one of the two members (clause 2.4.13).
type MetaType struct {
	VCTValues    []string `json:"vct_values,omitempty" yaml:"vct_values"`
	DoctypeValue string   `json:"doctype_value,omitempty" yaml:"doctype_value"`
}

// Claim is a claims path pointer of OpenID4VP: strings, non-negative
// integers and nulls (clause 2.4.2).
type Claim struct {
	Path []any `json:"path" yaml:"path"`
}

// ProvidedAttestation is an attestation type that a service issues (clause
// 2.4.8): the vct of an SD-JWT VC or the doctype of an mdoc.
type ProvidedAttestation struct {
	Format string `json:"format" yaml:"format"`
	Type   string `json:"type" yaml:"type"`
}

// ServiceReference points to a service of any register (clause 2.4.14).
type ServiceReference struct {
	Identifier        string `json:"identifier" yaml:"identifier"`
	ServiceIdentifier string `json:"serviceIdentifier" yaml:"serviceIdentifier"`
	RegistryURI       string `json:"registryURI" yaml:"registryURI"`
}

// SupervisoryAuthority is the data protection authority of the entity (clause 2.4.7).
type SupervisoryAuthority struct {
	Name    string   `json:"name" yaml:"name"`
	Country string   `json:"country" yaml:"country"`
	Email   []string `json:"email,omitempty" yaml:"email"`
	Phone   []string `json:"phone,omitempty" yaml:"phone"`
	FormURI []string `json:"formURI,omitempty" yaml:"formURI"`
}

// MultiLangString is a text in one language (clause 2.4.6).
type MultiLangString struct {
	Lang    string `json:"lang" yaml:"lang"`
	Content string `json:"content" yaml:"content"`
}

// LegalPerson is the legal person behind the entity (TS2).
type LegalPerson struct {
	LegalName        []string `json:"legalName" yaml:"legalName"`
	EstablishedByLaw []Law    `json:"establishedByLaw,omitempty" yaml:"establishedByLaw"`
}

// Law is a legal reference (TS2).
type Law struct {
	LegislativeIdentifier string   `json:"legislativeIdentifier" yaml:"legislativeIdentifier"`
	LegalBasis            []string `json:"legalBasis,omitempty" yaml:"legalBasis"`
}

// Identifier is an identifier of the entity and the URI of its type (TS2).
type Identifier struct {
	Identifier string `json:"identifier" yaml:"identifier"`
	Type       string `json:"type" yaml:"type"`
}

// Policy is a published policy and the URI of its type (TS2).
type Policy struct {
	Type      string `json:"type" yaml:"type"`
	PolicyURI string `json:"policyURI" yaml:"policyURI"`
}
