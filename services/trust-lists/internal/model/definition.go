package model

import (
	"crypto/x509"
	"time"
)

// Kind of a list: it selects the syntax binding and the signature format.
// Only the JSON LoTE signed with compact JAdES exists today; the LoTL and the
// Trusted List (TS 119 612, XML, XAdES) will be new kinds.
type Kind string

// KindLoTEJSON is a LoTE in the JSON binding, signed with compact JAdES.
const KindLoTEJSON Kind = "lote-json"

// SchemeOperator is the body that builds, signs and publishes the lists.
type SchemeOperator struct {
	Name        string
	Territory   string
	Email       string
	Website     string
	Address     Address
	Signer      *x509.Certificate // certificate of the list signer
	PolicyNotes string            // legal notice shown in every list
}

// Address is a postal address.
type Address struct {
	Street     string
	Locality   string
	PostalCode string
	Country    string
}

// ListDef is the source-agnostic definition of one list. A YAML file fills it
// today; a registrar will fill it later.
type ListDef struct {
	Name     string // URL id, e.g. "pid-providers"
	Kind     Kind
	Profile  string // profile id, see package profile
	Title    string // English name of the scheme
	Entities []EntityDef
}

// EntityDef is one trusted entity with its single service.
type EntityDef struct {
	Name                   string
	OrganizationIdentifier string // empty when the certificate has none
	Country                string // member state responsible for the entity
	Address                Address
	Email                  string
	Phone                  string
	InformationURLs        []string // policies and additional information
	LawReference           string   // OJ:... (public sector bodies only)
	Service                ServiceDef
}

// ServiceDef is the service of an entity.
type ServiceDef struct {
	Name               string
	Certificate        *x509.Certificate
	StatusStartingTime time.Time // zero when the profile has no service status
}
