package register

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"time"

	"github.com/fikua/fikua-ohvea/services/registrar/internal/model"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/schema"
)

// entitlements are the values of ETSI TS 119 475.
var entitlements = []string{
	model.EntitlementServiceProvider,
	model.EntitlementPIDProvider,
	model.EntitlementQEAAProvider,
	model.EntitlementNonQEAAProvider,
	model.EntitlementPubEAAProvider,
	model.EntitlementPrefix + "QCert_for_ESeal_Provider",
	model.EntitlementPrefix + "QCert_for_ESig_Provider",
	model.EntitlementPrefix + "rQSealCDs_Provider",
	model.EntitlementPrefix + "rQSigCDs_Provider",
	model.EntitlementPrefix + "ESig_ESeal_Creation_Provider",
}

// attestationProviders are the entitlements that issue attestations.
var attestationProviders = []string{
	model.EntitlementPIDProvider,
	model.EntitlementQEAAProvider,
	model.EntitlementNonQEAAProvider,
	model.EntitlementPubEAAProvider,
}

// slug is the form of our own identifiers: they go in URLs and certificates.
var slug = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// problems collects every error of the file, so one run shows them all.
type problems []error

func (p *problems) require(ok bool, format string, args ...any) {
	if !ok {
		*p = append(*p, fmt.Errorf(format, args...))
	}
}

func check(registrar Registrar, parties []model.WalletRelyingParty) error {
	var p problems
	p.require(registrar.Name != "" && registrar.Identifier != "", "the registrar needs a name and an identifier")
	p.require(len(parties) > 0, "no relying party")
	identifiers, uses := map[string]bool{}, map[string]bool{}
	for i, party := range parties {
		where := fmt.Sprintf("relying party %d", i+1)
		if len(party.Identifier) == 0 {
			p.require(false, "%s: no identifier", where)
			continue
		}
		where = party.ID()
		for _, id := range party.Identifier {
			p.require(id.Identifier != "" && isURL(id.Type), "%s: an identifier needs a value and a type URI", where)
			p.require(!identifiers[id.Identifier], "%s: identifier %q is repeated", where, id.Identifier)
			identifiers[id.Identifier] = true
		}
		checkParty(&p, where, party, uses)
		if err := schema.Validate(party); err != nil {
			p = append(p, fmt.Errorf("%s: %w", where, err))
		}
	}
	return errors.Join(p...)
}

func checkParty(p *problems, where string, w model.WalletRelyingParty, uses map[string]bool) {
	p.require(len(w.LegalPerson.LegalName) > 0, "%s: no legalName", where)
	p.require(len(w.Country) == 2, "%s: country %q is not an alpha-2 code", where, w.Country)
	p.require(w.IsPSB != nil, "%s: no isPSB", where)
	checkPolicies(p, where+": policy", w.Policy)
	a := w.SupervisoryAuthority
	p.require(a.Name != "" && len(a.Country) == 2, "%s: the supervisoryAuthority needs a name and a country", where)
	p.require(len(a.Email)+len(a.Phone)+len(a.FormURI) > 0, "%s: the supervisoryAuthority needs an email, a phone or a formURI", where)
	checkDates(p, where, w.CreatedAt, w.RevokedAt)
	p.require(len(w.Services) > 0, "%s: no services", where)
	services := map[string]bool{}
	for _, s := range w.Services {
		at := where + "/" + s.ServiceIdentifier
		p.require(slug.MatchString(s.ServiceIdentifier), "%s: the serviceIdentifier is not lower-case words with hyphens", at)
		p.require(!services[s.ServiceIdentifier], "%s: the serviceIdentifier is repeated", at)
		services[s.ServiceIdentifier] = true
		p.require(w.RevokedAt == nil || s.Status == model.StatusRevoked, "%s: the entity is revoked and the service is not", at)
		checkService(p, at, s)
		for _, u := range s.IntendedUses {
			at := at + "/" + u.IntendedUseIdentifier
			p.require(slug.MatchString(u.IntendedUseIdentifier), "%s: the intendedUseIdentifier is not lower-case words with hyphens", at)
			p.require(!uses[u.IntendedUseIdentifier], "%s: the intendedUseIdentifier is repeated", at)
			uses[u.IntendedUseIdentifier] = true
			checkIntendedUse(p, at, u)
		}
	}
}

func checkService(p *problems, at string, s model.Service) {
	p.require(s.ServiceTradeName != "", "%s: no serviceTradeName", at)
	p.require(s.SupportURI != "" || s.Email != "" || s.Phone != "", "%s: no supportURI, email or phone", at)
	checkTexts(p, at+": srvDescription", s.SrvDescription)
	checkDates(p, at, s.CreatedAt, s.SuspendedAt)
	checkDates(p, at, s.CreatedAt, s.RevokedAt)
	switch s.Status {
	case model.StatusActive:
		p.require(s.SuspendedAt == nil && s.RevokedAt == nil, "%s: active with an end date", at)
	case model.StatusSuspended:
		p.require(s.SuspendedAt != nil && s.RevokedAt == nil, "%s: suspended needs suspendedAt and no revokedAt", at)
	case model.StatusRevoked:
		p.require(s.RevokedAt != nil, "%s: revoked needs revokedAt", at)
	default:
		p.require(false, "%s: unknown status %q", at, s.Status)
	}

	p.require(s.IsIntermediary != nil, "%s: no isIntermediary", at)
	intermediary := s.IsIntermediary != nil && *s.IsIntermediary
	p.require(!intermediary || len(s.UsesIntermediaries) == 0, "%s: an intermediary cannot use intermediaries", at)
	p.require(intermediary || len(s.ServedWRPServices) == 0, "%s: only an intermediary has servedWRPServices", at)

	issues := false
	for _, e := range s.Entitlements {
		p.require(slices.Contains(entitlements, e), "%s: unknown entitlement %q", at, e)
		issues = issues || slices.Contains(attestationProviders, e)
	}
	p.require(len(s.Entitlements) > 0 || intermediary, "%s: no entitlements", at)
	p.require(issues == (len(s.ProvidesAttestations) > 0), "%s: an attestation provider, and only it, has providesAttestations", at)
	for _, a := range s.ProvidesAttestations {
		p.require(knownFormat(a.Format) && a.Type != "", "%s: a provided attestation needs a known format and a type", at)
	}
	if len(s.IssuerPolicies) > 0 {
		checkPolicies(p, at+": issuerPolicies", s.IssuerPolicies)
	}
	asks := slices.Contains(s.Entitlements, model.EntitlementServiceProvider)
	p.require(asks == (len(s.IntendedUses) > 0), "%s: a Service_Provider, and only it, has intendedUses", at)
}

func checkIntendedUse(p *problems, at string, u model.IntendedUse) {
	checkTexts(p, at+": purpose", u.Purpose)
	checkPolicies(p, at+": privacyPolicy", u.PrivacyPolicy)
	for _, policy := range u.PrivacyPolicy {
		p.require(policy.Type == model.PolicyPrivacyStatement, "%s: the privacyPolicy is not a privacy statement", at)
	}
	checkDates(p, at, u.CreatedAt, u.RevokedAt)
	p.require(len(u.Credentials) > 0, "%s: no credentials", at)
	for _, c := range u.Credentials {
		switch c.Format {
		case model.FormatSDJWT:
			p.require(len(c.Meta.VCTValues) > 0 && c.Meta.DoctypeValue == "", "%s: %s needs vct_values only", at, c.Format)
		case model.FormatMDoc:
			p.require(len(c.Meta.VCTValues) == 0 && c.Meta.DoctypeValue != "", "%s: %s needs doctype_value only", at, c.Format)
		default:
			p.require(false, "%s: unknown credential format %q", at, c.Format)
		}
		p.require(len(c.Claims) > 0, "%s: a credential without claims", at)
	}
}

func checkTexts(p *problems, at string, texts []model.MultiLangString) {
	p.require(len(texts) > 0, "%s: empty", at)
	langs := map[string]bool{}
	for _, t := range texts {
		p.require(len(t.Lang) == 2 && t.Content != "", "%s: a text needs a language and a content", at)
		p.require(!langs[t.Lang], "%s: language %q is repeated", at, t.Lang)
		langs[t.Lang] = true
	}
}

func checkPolicies(p *problems, at string, policies []model.Policy) {
	p.require(len(policies) > 0, "%s: empty", at)
	for _, policy := range policies {
		p.require(isURL(policy.Type) && isURL(policy.PolicyURI), "%s: a policy needs a type URI and a policyURI", at)
	}
}

func checkDates(p *problems, at string, created time.Time, end *time.Time) {
	p.require(!created.IsZero(), "%s: no createdAt", at)
	p.require(end == nil || !end.Before(created), "%s: an end date is before createdAt", at)
}

func knownFormat(f string) bool { return f == model.FormatSDJWT || f == model.FormatMDoc }

func isURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}
