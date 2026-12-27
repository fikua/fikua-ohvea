// Package regcert issues the registration certificates (WRPRC) of the
// register: ETSI TS 119 475 v1.2.1, clause 5.2, as JWT.
//
// There is one certificate for each service that issues attestations, and one
// for each intended use of a service that asks for data (ARF RPRC_09, 13).
// They come from the register each time, so nothing is stored. The status list
// has the certificates of today as valid and every other index as revoked: a
// change in the register revokes what was issued before it.
package regcert

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/fikua/fikua-ohvea/services/registrar/internal/model"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
)

const (
	// Type is the typ of a certificate.
	Type = "rc-wrp+jwt"
	// PolicyID is the certificate policy of ETSI for registration certificates.
	PolicyID = "0.4.0.19475.3.1"
	// Validity of a certificate. TS 119 475 allows 12 months.
	Validity = 30 * 24 * time.Hour
	// ListSize is the number of indexes of the status list. A hash of the
	// content chooses the index of a certificate.
	ListSize = 1 << 17
)

// Certificate is the payload of a registration certificate.
type Certificate struct {
	Name     string `json:"name"`
	Legal    string `json:"sub_ln"`
	Subject  string `json:"sub"`
	Country  string `json:"country"`
	Registry string `json:"registry_uri"`
	// ServiceID and ServiceName are of ARF RPRC_04a. TS 119 475 v1.2.1 has no
	// member for them yet: these names are ours.
	ServiceID    string       `json:"service_id"`
	ServiceName  string       `json:"service_name"`
	Descriptions [][]Text     `json:"srv_description"`
	Entitlements []string     `json:"entitlements"`
	Privacy      string       `json:"privacy_policy"`
	Info         string       `json:"info_uri,omitempty"`
	Support      string       `json:"support_uri"`
	Supervisor   Supervisor   `json:"supervisory_authority"`
	PolicyID     []string     `json:"policy_id"`
	Policy       string       `json:"certificate_policy"`
	PublicBody   bool         `json:"public_body"`
	Provides     []Credential `json:"provides_attestations,omitempty"`
	Purpose      []Text       `json:"purpose,omitempty"`
	Credentials  []Credential `json:"credentials,omitempty"`
	IntendedUse  string       `json:"intended_use_id,omitempty"`
	Intermediary *Subject     `json:"intermediary,omitempty"`
	Actor        *Subject     `json:"act,omitempty"`
	ID           string       `json:"jti"`
	IssuedAt     int64        `json:"iat"`
	ExpiresAt    int64        `json:"exp"`
	Status       status       `json:"status"`
}

// Text is a text in one language.
type Text struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// Supervisor is the data protection authority (ARF RPRC_12).
type Supervisor struct {
	Name    string `json:"name"`
	Country string `json:"country"`
	Email   string `json:"email,omitempty"`
	Phone   string `json:"phone,omitempty"`
	URI     string `json:"uri,omitempty"`
}

// Credential is what is issued or asked for. TS 119 475 calls its claims
// "claim".
type Credential struct {
	Format string         `json:"format"`
	Meta   model.MetaType `json:"meta"`
	Claim  []model.Claim  `json:"claim,omitempty"`
}

// Subject identifies an intermediary.
type Subject struct {
	Sub  string `json:"sub"`
	Name string `json:"name,omitempty"`
}

type status struct {
	StatusList statusRef `json:"status_list"`
}

type statusRef struct {
	Idx int64  `json:"idx"`
	URI string `json:"uri"`
}

// Issuer makes the certificates of a register whose API is at baseURL.
type Issuer struct{ baseURL string }

// New returns an Issuer.
func New(baseURL string) Issuer { return Issuer{baseURL: baseURL} }

// ListURI is the address of the status list.
func (i Issuer) ListURI() string { return i.baseURL + "/status-lists/1" }

// Find returns the certificate of a service, or of one of its intended uses.
// use is empty for a service that issues attestations. ok is false when the
// register has none in force at now.
func (i Issuer) Find(r *register.Register, identifier, service, use string, now time.Time) (cert Certificate, ok bool) {
	p, ok := r.Service(identifier, service)
	if !ok {
		return Certificate{}, false
	}
	for _, c := range i.of(p, now) {
		if c.IntendedUse == use {
			return c.at(now), true
		}
	}
	return Certificate{}, false
}

// StatusList is the packed list (statuslist.Bits for each index) at now: 0 for
// the certificates in force, 1 for the rest.
func (i Issuer) StatusList(r *register.Register, now time.Time) ([]byte, error) {
	raw := make([]byte, ListSize/4)
	for at := range raw {
		raw[at] = 0b01010101
	}
	taken := map[int64]string{}
	for _, p := range r.Parties() {
		for _, c := range i.of(p, now) {
			idx := c.Status.StatusList.Idx
			if other, repeated := taken[idx]; repeated {
				return nil, fmt.Errorf("regcert: %s and %s have the same index", other, c.ID)
			}
			taken[idx] = c.ID
			raw[idx/4] &^= 1 << (idx % 4 * 2)
		}
	}
	return raw, nil
}

// of returns the certificates of p that are in force, without their dates.
func (i Issuer) of(p model.WalletRelyingParty, now time.Time) []Certificate {
	if p.RevokedAt != nil && !p.RevokedAt.After(now) {
		return nil
	}
	var out []Certificate
	for _, s := range p.Services {
		if s.Status != model.StatusActive || s.CreatedAt.After(now) {
			continue
		}
		base := i.base(p, s)
		if len(s.ProvidesAttestations) > 0 {
			c := base
			for _, a := range s.ProvidesAttestations {
				c.Provides = append(c.Provides, provided(a))
			}
			if len(s.IssuerPolicies) > 0 {
				c.Privacy = s.IssuerPolicies[0].PolicyURI
			}
			out = append(out, i.identified(c))
		}
		for _, u := range s.IntendedUses {
			if u.CreatedAt.After(now) || (u.RevokedAt != nil && !u.RevokedAt.After(now)) {
				continue
			}
			c := base
			c.IntendedUse, c.Purpose, c.Privacy = u.IntendedUseIdentifier, texts(u.Purpose), u.PrivacyPolicy[0].PolicyURI
			for _, a := range u.Credentials {
				c.Credentials = append(c.Credentials, Credential{Format: a.Format, Meta: a.Meta, Claim: a.Claims})
			}
			out = append(out, i.identified(c))
		}
	}
	return out
}

func (i Issuer) base(p model.WalletRelyingParty, s model.Service) Certificate {
	a := p.SupervisoryAuthority
	c := Certificate{
		Name: p.TradeName, Legal: p.LegalPerson.LegalName[0], Subject: p.ID(), Country: p.Country, Registry: p.RegistryURI,
		ServiceID: s.ServiceIdentifier, ServiceName: s.ServiceTradeName,
		Descriptions: [][]Text{texts(s.SrvDescription)}, Entitlements: slices.Concat(s.Entitlements, s.SubEntitlements),
		Info: first(p.InfoURI), Support: support(s),
		Supervisor: Supervisor{Name: a.Name, Country: a.Country, Email: first(a.Email), Phone: first(a.Phone), URI: first(a.FormURI)},
		PolicyID:   []string{PolicyID}, Policy: i.baseURL + "/policy", PublicBody: *p.IsPSB,
	}
	if c.Name == "" {
		c.Name = c.Legal
	}
	if len(s.UsesIntermediaries) > 0 {
		c.Intermediary = &Subject{Sub: s.UsesIntermediaries[0].Identifier}
		c.Actor = c.Intermediary
	}
	return c
}

// identified gives c its identifier and its index: a hash of its content.
func (i Issuer) identified(c Certificate) Certificate {
	content, _ := json.Marshal(c) // only strings, numbers and lists
	hash := sha256.Sum256(content)
	c.ID = fmt.Sprintf("%x", hash[:16])
	c.Status.StatusList = statusRef{Idx: int64(binary.BigEndian.Uint64(hash[16:24]) % ListSize), URI: i.ListURI()}
	return c
}

func (c Certificate) at(now time.Time) Certificate {
	c.IssuedAt, c.ExpiresAt = now.Unix(), now.Add(Validity).Unix()
	return c
}

func provided(a model.ProvidedAttestation) Credential {
	if a.Format == model.FormatMDoc {
		return Credential{Format: a.Format, Meta: model.MetaType{DoctypeValue: a.Type}}
	}
	return Credential{Format: a.Format, Meta: model.MetaType{VCTValues: []string{a.Type}}}
}

// support is where a person asks for the deletion of data (ARF RPRC_11).
func support(s model.Service) string {
	switch {
	case s.SupportURI != "":
		return s.SupportURI
	case s.Email != "":
		return "mailto:" + s.Email
	default:
		return "tel:" + s.Phone
	}
}

func texts(in []model.MultiLangString) []Text {
	out := make([]Text, len(in))
	for i, t := range in {
		out[i] = Text{Lang: t.Lang, Value: t.Content}
	}
	return out
}

func first(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}
