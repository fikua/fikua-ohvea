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

// EntityDef is one trusted entity with its services.
type EntityDef struct {
	Name                   string
	OrganizationIdentifier string // empty when the certificate has none
	Country                string // member state responsible for the entity
	Address                Address
	Email                  string
	Phone                  string
	InformationURLs        []string // policies and additional information
	LawReference           string   // OJ:... (public sector bodies only)
	Services               []ServiceDef
	StatusChanges          []StatusChange // in order
}

// StatusChange says when an entity stopped being trusted, or is trusted again.
// The changes stay in the definition for ever: a validator needs the status of
// a date in the past. In a list with service status they are the history of its
// services; from the others, an entity that is not trusted now is absent.
type StatusChange struct {
	Status string
	Since  time.Time
	Reason string
}

// Statuses of a StatusChange.
const (
	StatusSuspended  = "suspended"
	StatusWithdrawn  = "withdrawn" // for good
	StatusReinstated = "reinstated"
)

// Trusted says whether the entity is to be trusted now.
func (e EntityDef) Trusted() bool {
	return len(e.StatusChanges) == 0 || e.StatusChanges[len(e.StatusChanges)-1].Status == StatusReinstated
}

// Period is a time in which a service had the same status, trusted or not.
type Period struct {
	Trusted bool
	Since   time.Time
}

// Periods are those of s, a service of e, from now to the past, as the lists
// write them. There is one at least.
func (e EntityDef) Periods(s ServiceDef) []Period {
	periods := []Period{{Trusted: true, Since: s.StatusStartingTime}}
	for _, c := range e.StatusChanges {
		trusted := c.Status == StatusReinstated
		if c.Since.After(s.StatusStartingTime) && trusted != periods[0].Trusted {
			periods = append([]Period{{Trusted: trusted, Since: c.Since}}, periods...)
		}
	}
	return periods
}

// NationalList is the Trusted List of a member state (TS 119 612): its
// providers of qualified attestations.
type NationalList struct {
	Title     string
	Operator  SchemeOperator
	Providers []EntityDef
}

// ServiceKind says what a service does: it selects the ServiceTypeIdentifier
// of the profile (TS 119 602 Annexes D to H).
type ServiceKind string

const (
	// ServiceIssuance signs what the entity issues: credentials, WIAs or
	// certificates.
	ServiceIssuance ServiceKind = "issuance"
	// ServiceRevocation signs the validity status information of what the
	// entity issues: a status list or a CRL (ARF 3.0 PPNot_03a, WPNot_03a,
	// PuBPNot_05, RPACANot_03b).
	ServiceRevocation ServiceKind = "revocation"
)

// ServiceDef is one service of an entity.
type ServiceDef struct {
	Kind               ServiceKind
	Name               string
	Certificate        *x509.Certificate
	StatusStartingTime time.Time // zero when the profile has no service status
}
