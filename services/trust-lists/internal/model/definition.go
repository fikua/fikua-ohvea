package model

import (
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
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

// StatusDates are when the lists published each change of status. A change
// starts then, and not at its Since: a date before the issue of the list would
// change what others validated already (TS 119 612, 5.5.5; TS 119 602, table H.3).
type StatusDates map[string]time.Time

func statusKey(id string, c StatusChange) string {
	return id + " " + c.Status + " " + c.Since.UTC().Format(time.RFC3339)
}

// statusIDs name each entity in the keys: its identifier, or its name when it has
// none. A withdrawn entity that is notified again is another entry with the same
// identifier, after the first one: it gets a number.
func statusIDs(entities []EntityDef) []string {
	ids, seen := make([]string, len(entities)), map[string]int{}
	for i, e := range entities {
		id := e.OrganizationIdentifier
		if id == "" {
			id = e.Name
		}
		seen[id]++
		ids[i] = numbered(id, seen[id])
	}
	return ids
}

func numbered(id string, n int) string {
	if n == 1 {
		return id
	}
	return fmt.Sprintf("%s #%d", id, n)
}

// Next returns d with the changes of entities that no version has: the version
// issued at now publishes them. The first version of a list changes nothing
// that others validated, and keeps their Since.
//
// It fails when a change of d is not in entities: someone deleted or edited a
// line. What a list published stays, so the list waits for the right definition.
func (d StatusDates) Next(entities []EntityDef, now time.Time, first bool) (StatusDates, error) {
	next, moved := StatusDates{}, map[string]string{}
	for key, at := range d {
		if old, now, ok := strings.Cut(key, became); ok {
			moved[old], next[key] = now, at
		}
	}
	ids := statusIDs(entities)
	for i, e := range entities {
		for _, c := range e.StatusChanges {
			key := statusKey(ids[i], c)
			at, published := d[key]
			if old := d.withoutIdentifier(e, c, ids, moved); !published && old != "" {
				at, published = d[old], true
				moved[old], next[old+became+key] = key, at
			}
			switch {
			case published:
			case first:
				at = c.Since
			default:
				at = now
			}
			next[key] = at
		}
	}
	for key := range d {
		_, here := next[key]
		if _, isMoved := next[moved[key]]; !here && !isMoved {
			return nil, fmt.Errorf("model: the published change of status %q is not in the definition: put its line back as it was, under the same entity, and correct it with another line", key)
		}
	}
	return next, nil
}

// became joins two keys of one change: that of before the entity had an
// identifier, and the one of now. The entity can have another name later.
const became = "\n=> "

// withoutIdentifier is the key with which c was published when e had no
// identifier, or empty. ids are those of the entities of now, and moved the keys
// that another change has.
func (d StatusDates) withoutIdentifier(e EntityDef, c StatusChange, ids []string, moved map[string]string) string {
	if e.OrganizationIdentifier == "" {
		return ""
	}
	for n := range ids {
		id := numbered(e.Name, n+1)
		key := statusKey(id, c)
		_, published := d[key]
		_, taken := moved[key]
		if published && !taken && !slices.Contains(ids, id) {
			return key
		}
	}
	return ""
}

// Apply returns entities with the dates of d.
func (d StatusDates) Apply(entities []EntityDef) []EntityDef {
	out, ids := slices.Clone(entities), statusIDs(entities)
	for i, e := range out {
		out[i].StatusChanges = slices.Clone(e.StatusChanges)
		for j, c := range e.StatusChanges {
			if at, ok := d[statusKey(ids[i], c)]; ok {
				out[i].StatusChanges[j].Since = at
			}
		}
	}
	return out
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
