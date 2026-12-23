package register

import (
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/fikua/fikua-ohvea/services/registrar/internal/model"
)

// Query holds the filters of GET /wrp. An empty filter matches everything.
//
// Every filter must match. The filters on a service must match in the same
// service, those on an intended use in the same intended use, and those on a
// credential in the same credential: "asks for birthdate in dc+sd-jwt" must
// not match an entity that asks for birthdate only in mso_mdoc.
type Query struct {
	Identifier          string
	LegalName           string // part of it, any case
	TradeName           string // part of it, any case; of the entity or of a service
	Policy              string // of the entity, of a service or of an intended use
	ServiceIdentifier   string
	Entitlement         string // entitlement or sub-entitlement
	ProvidedAttestation string
	UsesIntermediary    string
	IsIntermediary      *bool
	Use                 UseQuery
}

// UseQuery holds the filters on an intended use.
type UseQuery struct {
	IntendedUseIdentifier string
	PrivacyPolicy         string // only GET /wrp/check-intended-use uses it
	CredentialFormat      string
	CredentialMeta        string // a vct or a doctype
	ClaimPath             []any
}

func (q UseQuery) empty() bool {
	return q.IntendedUseIdentifier == "" && q.PrivacyPolicy == "" && !q.hasCredential()
}

func (q UseQuery) hasCredential() bool {
	return q.CredentialFormat != "" || q.CredentialMeta != "" || q.ClaimPath != nil
}

// Page is one page of results. Next is the identifier of its last entity when
// more follow, else empty.
type Page struct {
	Parties []model.WalletRelyingParty
	Next    string
}

// Find returns at most limit entities that match q, from the first whose
// identifier is after the given one.
func (r *Register) Find(q Query, limit int, after string) Page {
	page := Page{Parties: []model.WalletRelyingParty{}}
	for _, p := range r.parties {
		if p.ID() <= after {
			continue
		}
		match, ok := q.match(p)
		if !ok {
			continue
		}
		if len(page.Parties) == limit {
			page.Next = page.Parties[limit-1].ID()
			break
		}
		page.Parties = append(page.Parties, match)
	}
	return page
}

// match returns the entity as the answer shows it: with only the matching
// service when the query names one (TS5, clause 3.1.2).
func (q Query) match(p model.WalletRelyingParty) (model.WalletRelyingParty, bool) {
	if q.Identifier != "" && !p.HasIdentifier(q.Identifier) {
		return p, false
	}
	if q.LegalName != "" && !slices.ContainsFunc(p.LegalPerson.LegalName, func(n string) bool { return contains(n, q.LegalName) }) {
		return p, false
	}
	for _, s := range p.Services {
		if !q.matchService(p, s) {
			continue
		}
		if q.ServiceIdentifier != "" {
			return p.WithServices(s), true
		}
		return p, true
	}
	return p, false
}

func (q Query) matchService(p model.WalletRelyingParty, s model.Service) bool {
	switch {
	case q.ServiceIdentifier != "" && s.ServiceIdentifier != q.ServiceIdentifier,
		q.TradeName != "" && !contains(p.TradeName, q.TradeName) && !contains(s.ServiceTradeName, q.TradeName),
		q.Policy != "" && !hasPolicy(p, s, q.Policy),
		q.Entitlement != "" && !slices.Contains(s.Entitlements, q.Entitlement) && !slices.Contains(s.SubEntitlements, q.Entitlement),
		q.ProvidedAttestation != "" && !slices.ContainsFunc(s.ProvidesAttestations, func(a model.ProvidedAttestation) bool { return a.Type == q.ProvidedAttestation }),
		q.UsesIntermediary != "" && !slices.ContainsFunc(s.UsesIntermediaries, func(i model.ServiceReference) bool { return i.ServiceIdentifier == q.UsesIntermediary }),
		q.IsIntermediary != nil && *s.IsIntermediary != *q.IsIntermediary:
		return false
	}
	return q.Use.empty() || slices.ContainsFunc(s.IntendedUses, q.Use.match)
}

func (q UseQuery) match(u model.IntendedUse) bool {
	if q.IntendedUseIdentifier != "" && u.IntendedUseIdentifier != q.IntendedUseIdentifier {
		return false
	}
	if q.PrivacyPolicy != "" && !hasPolicyURI(u.PrivacyPolicy, q.PrivacyPolicy) {
		return false
	}
	return !q.hasCredential() || slices.ContainsFunc(u.Credentials, q.matchCredential)
}

func (q UseQuery) matchCredential(c model.Credential) bool {
	if q.CredentialFormat != "" && c.Format != q.CredentialFormat {
		return false
	}
	if q.CredentialMeta != "" && c.Meta.DoctypeValue != q.CredentialMeta && !slices.Contains(c.Meta.VCTValues, q.CredentialMeta) {
		return false
	}
	return q.ClaimPath == nil || slices.ContainsFunc(c.Claims, func(claim model.Claim) bool { return samePath(claim.Path, q.ClaimPath) })
}

// Covers says whether, at now, an intended use in force matches q: its
// service is active, and neither the intended use nor the entity has ended.
// Empty identifier and serviceIdentifier mean any.
func (r *Register) Covers(identifier, serviceIdentifier string, q UseQuery, now time.Time) bool {
	for _, p := range r.parties {
		if identifier != "" && !p.HasIdentifier(identifier) || !inForce(p.CreatedAt, p.RevokedAt, now) {
			continue
		}
		if slices.ContainsFunc(p.Services, func(s model.Service) bool {
			return (serviceIdentifier == "" || s.ServiceIdentifier == serviceIdentifier) && q.coveredBy(s, now)
		}) {
			return true
		}
	}
	return false
}

func (q UseQuery) coveredBy(s model.Service, now time.Time) bool {
	return s.Status == model.StatusActive && !s.CreatedAt.After(now) &&
		slices.ContainsFunc(s.IntendedUses, func(u model.IntendedUse) bool {
			return inForce(u.CreatedAt, u.RevokedAt, now) && q.match(u)
		})
}

func inForce(created time.Time, revoked *time.Time, now time.Time) bool {
	return !created.After(now) && (revoked == nil || revoked.After(now))
}

func contains(s, part string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(part))
}

func hasPolicyURI(policies []model.Policy, uri string) bool {
	return slices.ContainsFunc(policies, func(p model.Policy) bool { return p.PolicyURI == uri })
}

func hasPolicy(p model.WalletRelyingParty, s model.Service, uri string) bool {
	return hasPolicyURI(p.Policy, uri) || hasPolicyURI(s.IssuerPolicies, uri) ||
		slices.ContainsFunc(s.IntendedUses, func(u model.IntendedUse) bool { return hasPolicyURI(u.PrivacyPolicy, uri) })
}

// samePath compares the JSON of two paths: a number is an int in the YAML
// file and a float64 in a query.
func samePath(a, b []any) bool {
	x, errX := json.Marshal(a)
	y, errY := json.Marshal(b)
	return errX == nil && errY == nil && string(x) == string(y)
}
