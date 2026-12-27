// Package model holds the data model of a List of Trusted Entities (LoTE,
// ETSI TS 119 602 V1.1.1). The structs marshal to the field names of the
// official JSON binding (Annex A, scheme-explicit), so a LoTE is built as Go
// values and serialised with encoding/json.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// Document is the root of the JSON binding: {"LoTE": {...}}.
type Document struct {
	LoTE LoTE `json:"LoTE"`
}

// LoTE is the list itself, without its signature (the signature wraps the
// JSON document in a compact JAdES JWS).
type LoTE struct {
	ListAndSchemeInformation ListAndSchemeInformation `json:"ListAndSchemeInformation"`
	TrustedEntitiesList      []TrustedEntity          `json:"TrustedEntitiesList,omitempty"`
}

// ListAndSchemeInformation is clause 6.3.
type ListAndSchemeInformation struct {
	LoTEVersionIdentifier       int                `json:"LoTEVersionIdentifier"`
	LoTESequenceNumber          int                `json:"LoTESequenceNumber"`
	LoTEType                    string             `json:"LoTEType,omitempty"`
	SchemeOperatorName          []LangString       `json:"SchemeOperatorName"`
	SchemeOperatorAddress       *OperatorAddress   `json:"SchemeOperatorAddress,omitempty"`
	SchemeName                  []LangString       `json:"SchemeName,omitempty"`
	SchemeInformationURI        []LangURI          `json:"SchemeInformationURI,omitempty"`
	StatusDeterminationApproach string             `json:"StatusDeterminationApproach,omitempty"`
	SchemeTypeCommunityRules    []LangURI          `json:"SchemeTypeCommunityRules,omitempty"`
	SchemeTerritory             string             `json:"SchemeTerritory,omitempty"`
	PolicyOrLegalNotice         []PolicyOrNotice   `json:"PolicyOrLegalNotice,omitempty"`
	HistoricalInformationPeriod *int               `json:"HistoricalInformationPeriod,omitempty"`
	PointersToOtherLoTE         []OtherLoTEPointer `json:"PointersToOtherLoTE,omitempty"`
	ListIssueDateTime           Time               `json:"ListIssueDateTime"`
	NextUpdate                  Time               `json:"NextUpdate"`
	DistributionPoints          []string           `json:"DistributionPoints,omitempty"`
}

// LangString is a multilingual character string (clause 6.1.4).
type LangString struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// LangURI is a multilingual pointer (clause 6.1.4).
type LangURI struct {
	Lang     string `json:"lang"`
	URIValue string `json:"uriValue"`
}

// OperatorAddress is clause 6.3.5.
type OperatorAddress struct {
	SchemeOperatorPostalAddress     []PostalAddress `json:"SchemeOperatorPostalAddress"`
	SchemeOperatorElectronicAddress []LangURI       `json:"SchemeOperatorElectronicAddress"`
}

// PostalAddress is clauses 6.3.5.1 and 6.5.3.1.
type PostalAddress struct {
	Lang            string `json:"lang"`
	StreetAddress   string `json:"StreetAddress"`
	Locality        string `json:"Locality,omitempty"`
	StateOrProvince string `json:"StateOrProvince,omitempty"`
	PostalCode      string `json:"PostalCode,omitempty"`
	Country         string `json:"Country"`
}

// PolicyOrNotice is one element of PolicyOrLegalNotice (clause 6.3.11): either
// a LoTEPolicy pointer or a LoTELegalNotice text, never both in one list.
type PolicyOrNotice struct {
	LoTEPolicy      *LangURI `json:"LoTEPolicy,omitempty"`
	LoTELegalNotice string   `json:"LoTELegalNotice,omitempty"`
}

// OtherLoTEPointer is clause 6.3.13.
type OtherLoTEPointer struct {
	LoTELocation             string                   `json:"LoTELocation"`
	ServiceDigitalIdentities []ServiceDigitalIdentity `json:"ServiceDigitalIdentities"`
	LoTEQualifiers           []LoTEQualifier          `json:"LoTEQualifiers"`
}

// LoTEQualifier is the additional information of a pointer.
type LoTEQualifier struct {
	LoTEType                 string       `json:"LoTEType"`
	SchemeOperatorName       []LangString `json:"SchemeOperatorName"`
	SchemeTypeCommunityRules []LangURI    `json:"SchemeTypeCommunityRules,omitempty"`
	SchemeTerritory          string       `json:"SchemeTerritory,omitempty"`
	MimeType                 string       `json:"MimeType"`
}

// ServiceDigitalIdentity is clause 6.6.3. Only X.509 certificates are used.
type ServiceDigitalIdentity struct {
	X509Certificates []PKIObject `json:"X509Certificates,omitempty"`
	// X509SKIs are Base64 key identifiers: the history has them in the place of
	// the certificate.
	X509SKIs []string `json:"X509SKIs,omitempty"`
}

// PKIObject carries a Base64 DER certificate in Val.
type PKIObject struct {
	Val string `json:"val"`
}

// TrustedEntity is clause 6.4.1.
type TrustedEntity struct {
	TrustedEntityInformation TrustedEntityInformation `json:"TrustedEntityInformation"`
	TrustedEntityServices    []TrustedEntityService   `json:"TrustedEntityServices"`
}

// TrustedEntityInformation is clause 6.5.
type TrustedEntityInformation struct {
	TEName           []LangString `json:"TEName"`
	TETradeName      []LangString `json:"TETradeName,omitempty"`
	TEAddress        TEAddress    `json:"TEAddress"`
	TEInformationURI []LangURI    `json:"TEInformationURI"`
}

// TEAddress is clause 6.5.3.
type TEAddress struct {
	TEPostalAddress     []PostalAddress `json:"TEPostalAddress"`
	TEElectronicAddress []LangURI       `json:"TEElectronicAddress"`
}

// TrustedEntityService is clause 6.4.3. ServiceHistory (6.4.4) goes from the
// last status before the current one to the first.
type TrustedEntityService struct {
	ServiceInformation ServiceInformation   `json:"ServiceInformation"`
	ServiceHistory     []ServiceInformation `json:"ServiceHistory,omitempty"`
}

// ServiceInformation is clause 6.6.
type ServiceInformation struct {
	ServiceName            []LangString           `json:"ServiceName"`
	ServiceDigitalIdentity ServiceDigitalIdentity `json:"ServiceDigitalIdentity"`
	ServiceTypeIdentifier  string                 `json:"ServiceTypeIdentifier,omitempty"`
	ServiceStatus          string                 `json:"ServiceStatus,omitempty"`
	StatusStartingTime     *Time                  `json:"StatusStartingTime,omitempty"`
}

// Time is a date-time of a LoTE: UTC, whole seconds, with the "Z" designator
// (clause 6.1.3).
type Time struct{ time.Time }

// MarshalJSON writes the RFC 3339 UTC form without fractional seconds.
func (t Time) MarshalJSON() ([]byte, error) {
	return json.Marshal(t.UTC().Truncate(time.Second).Format("2006-01-02T15:04:05Z"))
}

// UnmarshalJSON reads an RFC 3339 date-time.
func (t *Time) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	p, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return fmt.Errorf("model: date-time %q: %w", s, err)
	}
	t.Time = p.UTC()
	return nil
}

// ContentHash identifies the content of the list: entities, pointers and the
// fixed scheme information, but not the sequence number nor the dates. Two
// builds with the same content have the same hash.
func (l LoTE) ContentHash() (string, error) {
	l.ListAndSchemeInformation.LoTESequenceNumber = 0
	l.ListAndSchemeInformation.ListIssueDateTime = Time{}
	l.ListAndSchemeInformation.NextUpdate = Time{}
	b, err := json.Marshal(Document{LoTE: l})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
