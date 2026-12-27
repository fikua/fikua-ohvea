package register_test

import (
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/fikua/fikua-ohvea/services/registrar/data"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/model"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
)

const (
	registry = "https://registrar.example"
	pid      = "NTRES-SANDBOXPID"
	padro    = "NTRES-SANDBOXPUBEAA"
	rp       = "NTRES-SANDBOXRP"
)

var now = time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)

// load reads the real register with each old text replaced by the new one.
func load(t *testing.T, replacements ...string) (*register.Register, error) {
	t.Helper()
	raw := string(data.Register)
	for i := 0; i < len(replacements); i += 2 {
		if !strings.Contains(raw, replacements[i]) {
			t.Fatalf("register.yaml has no %q", replacements[i])
		}
		raw = strings.Replace(raw, replacements[i], replacements[i+1], 1)
	}
	return register.Load([]byte(raw), registry)
}

func mustLoad(t *testing.T, replacements ...string) *register.Register {
	t.Helper()
	r, err := load(t, replacements...)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestLoad(t *testing.T) {
	r := mustLoad(t)
	if r.Len() != 3 {
		t.Errorf("%d entities", r.Len())
	}
	p, ok := r.Party(pid)
	if !ok || p.RegistryURI != registry || p.ProviderType != "WalletRelyingParty" || len(p.PostalAddress) == 0 {
		t.Errorf("unexpected entity %+v", p)
	}
}

// The entities have the name and the identifier of the trusted lists, so of
// their certificates.
func TestEntitiesAreThoseOfTheTrustedLists(t *testing.T) {
	raw, err := os.ReadFile("../../../trust-lists/data/lists.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var lists struct {
		Lists []struct {
			Entities []struct {
				Name string `yaml:"name"`
				ID   string `yaml:"organization_identifier"`
			} `yaml:"entities"`
		} `yaml:"lists"`
	}
	if err := yaml.Unmarshal(raw, &lists); err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, l := range lists.Lists {
		for _, e := range l.Entities {
			names[e.ID] = e.Name
		}
	}
	r := mustLoad(t)
	for _, id := range []string{pid, padro} {
		p, _ := r.Party(id)
		if names[id] == "" || p.LegalPerson.LegalName[0] != names[id] {
			t.Errorf("%s is %q in the register and %q in the lists", id, p.LegalPerson.LegalName, names[id])
		}
	}
}

func TestLoadRefuses(t *testing.T) {
	const active = "        status: active\n"
	for name, c := range map[string]struct{ old, new, want string }{
		"unknown field":            {"    isPSB: true", "    isPsb: true", "isPsb"},
		"no isPSB":                 {"    isPSB: true\n", "", "no isPSB"},
		"repeated identifier":      {"identifier: " + rp, "identifier: " + pid, "is repeated"},
		"no identifier type":       {"type: &id-type https", "type: &id-type xx", "type URI"},
		"no registrar":             {"  identifier: NTRES-SANDBOXREG\n", "", "the registrar needs"},
		"country":                  {"    country: ES", "    country: Spain", "alpha-2"},
		"no authority contact":     {"      email: [hola@fikua.com]\n    createdAt", "    createdAt", "supervisoryAuthority needs an email"},
		"no createdAt":             {"    createdAt: &start 2026-12-23T00:00:00Z", "    x-start: &start 2026-12-23T00:00:00Z", "x-start"},
		"entity ends before start": {"    isPSB: false", "    isPSB: false\n    revokedAt: 2020-01-01T00:00:00Z", "before createdAt"},
		"entity ended, service no": {"    isPSB: false", "    isPSB: false\n    revokedAt: 2027-01-01T00:00:00Z", "the service is not"},
		"service identifier":       {"serviceIdentifier: pid-issuer", "serviceIdentifier: PID issuer", "lower-case words"},
		"unknown status":           {active, "        status: paused\n", "unknown status"},
		"suspended without date":   {active, "        status: suspended\n", "needs suspendedAt"},
		"revoked without date":     {active, "        status: revoked\n", "needs revokedAt"},
		"active with date":         {active, active + "        revokedAt: 2027-01-01T00:00:00Z\n", "active with an end date"},
		"unknown entitlement":      {"Entitlement/PID_Provider", "Entitlement/PID", "unknown entitlement"},
		"issuer that asks":         {"Entitlement/PID_Provider", "Entitlement/Service_Provider", "only it, has providesAttestations"},
		"asks without a use":       {"Entitlement/PID_Provider", "Entitlement/Service_Provider", "only it, has intendedUses"},
		"intermediary":             {"isIntermediary: false", "isIntermediary: true\n        usesIntermediaries: [{identifier: a, serviceIdentifier: b, registryURI: https://c.example}]", "cannot use intermediaries"},
		"not an intermediary":      {"isIntermediary: false", "isIntermediary: false\n        servedWRPServices: [{identifier: a, serviceIdentifier: b, registryURI: https://c.example}]", "only an intermediary"},
		"provided format":          {"format: mso_mdoc", "format: jwt", "known format"},
		"language twice":           {"{ lang: es, content: Emite datos", "{ lang: en, content: Emite datos", "is repeated"},
		"use identifier":           {"intendedUseIdentifier: demo-portal-pid-sign-in", "intendedUseIdentifier: 'a b'", "lower-case words"},
		"requested format":         {"- format: dc+sd-jwt\n                meta", "- format: jwt\n                meta", "unknown credential format"},
		"meta of another format":   {"- format: dc+sd-jwt\n                meta", "- format: mso_mdoc\n                meta", "needs doctype_value only"},
		"privacy policy":           {"issuerPolicies: &privacy\n          - type: http://data.europa.eu/eudi/policy/privacy-statement", "issuerPolicies: &privacy\n          - type: http://data.europa.eu/eudi/policy/terms-and-conditions", "not a privacy statement"},
		"policy URL":               {"policyURI: https://fikua.com/en/legal/ohvea/terms/", "policyURI: terms", "policyURI"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := load(t, c.old, c.new); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want an error with %q", err, c.want)
			}
		})
	}
	for _, raw := range []string{"registrar: {name: a, identifier: b}", "relyingParties: [{country: ES}]"} {
		if _, err := register.Load([]byte(raw), registry); err == nil {
			t.Errorf("%q loads", raw)
		}
	}
}

func ids(p register.Page) string {
	var out []string
	for _, w := range p.Parties {
		out = append(out, w.ID())
	}
	return strings.Join(out, " ")
}

func TestFind(t *testing.T) {
	r := mustLoad(t)
	yes, no := true, false
	all := pid + " " + padro + " " + rp
	for name, c := range map[string]struct {
		q    register.Query
		want string
	}{
		"everything":           {register.Query{}, all},
		"identifier":           {register.Query{Identifier: rp}, rp},
		"identifier is exact":  {register.Query{Identifier: "NTRES"}, ""},
		"legal name":           {register.Query{LegalName: "pub-eaa"}, padro},
		"trade name":           {register.Query{TradeName: "DEMO"}, rp},
		"entity policy":        {register.Query{Policy: "https://fikua.com/en/legal/ohvea/terms/"}, all},
		"service policy":       {register.Query{Policy: "https://fikua.com/es/legal/ohvea/privacy/"}, all},
		"unknown policy":       {register.Query{Policy: "https://fikua.com/"}, ""},
		"entitlement":          {register.Query{Entitlement: model.EntitlementPubEAAProvider}, padro},
		"attestation":          {register.Query{ProvidedAttestation: "eu.europa.ec.eudi.pid.1"}, pid},
		"intermediary":         {register.Query{IsIntermediary: &yes}, ""},
		"no intermediary":      {register.Query{IsIntermediary: &no}, all},
		"uses an intermediary": {register.Query{UsesIntermediary: "x"}, ""},
		"intended use":         {register.Query{Use: register.UseQuery{IntendedUseIdentifier: "demo-portal-pid-sign-in"}}, rp},
		"credential":           {register.Query{Use: register.UseQuery{CredentialFormat: "dc+sd-jwt", CredentialMeta: "urn:eudi:pid:1", ClaimPath: []any{"birthdate"}}}, rp},
		"other claim":          {register.Query{Use: register.UseQuery{ClaimPath: []any{"nationalities"}}}, ""},
		"two filters":          {register.Query{Identifier: pid, Entitlement: model.EntitlementServiceProvider}, ""},
	} {
		if got := ids(r.Find(c.q, 20, "")); got != c.want {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestFindPages(t *testing.T) {
	r := mustLoad(t)
	first := r.Find(register.Query{}, 2, "")
	if ids(first) != pid+" "+padro || first.Next != padro {
		t.Fatalf("first page %q, next %q", ids(first), first.Next)
	}
	last := r.Find(register.Query{}, 2, first.Next)
	if ids(last) != rp || last.Next != "" {
		t.Errorf("last page %q, next %q", ids(last), last.Next)
	}
	if full := r.Find(register.Query{}, 3, ""); full.Next != "" {
		t.Error("a full last page has a next page")
	}
}

// A second service of the relying party, to see how one is picked.
const secondService = `      - serviceTradeName: Second
        serviceIdentifier: second
        email: a@example.com
        srvDescription: [{ lang: en, content: Second }]
        entitlements: [https://uri.etsi.org/19475/Entitlement/Service_Provider]
        intendedUses:
          - intendedUseIdentifier: second-use
            purpose: [{ lang: en, content: Second }]
            privacyPolicy: *privacy
            createdAt: *start
            credentials:
              - format: mso_mdoc
                meta: { doctype_value: eu.europa.ec.eudi.pid.1 }
                claims: [{ path: [eu.europa.ec.eudi.pid.1, birth_date] }]
        isIntermediary: false
        status: active
        createdAt: *start
      - serviceTradeName: Fikua Ohvea demo portal (TEST)
`

func TestFiltersMatchTogether(t *testing.T) {
	r := mustLoad(t, "      - serviceTradeName: Fikua Ohvea demo portal (TEST)\n", secondService)
	// birthdate is asked in dc+sd-jwt and mso_mdoc is used, but not together.
	apart := register.Query{Use: register.UseQuery{CredentialFormat: "mso_mdoc", ClaimPath: []any{"birthdate"}}}
	if got := ids(r.Find(apart, 20, "")); got != "" {
		t.Errorf("filters of two credentials match %q", got)
	}
	long := register.Query{Use: register.UseQuery{ClaimPath: []any{"eu.europa.ec.eudi.pid.1", "birth_date"}}}
	if page := r.Find(long, 20, ""); ids(page) != rp || len(page.Parties[0].Services) != 2 {
		t.Errorf("got %q, want the entity with its two services", ids(page))
	}
	one := r.Find(register.Query{ServiceIdentifier: "second"}, 20, "")
	if ids(one) != rp || len(one.Parties[0].Services) != 1 || one.Parties[0].Services[0].ServiceIdentifier != "second" {
		t.Errorf("serviceIdentifier does not leave only that service")
	}
	if p, _ := r.Party(rp); len(p.Services) != 2 {
		t.Error("a query changes the register")
	}
}

func TestService(t *testing.T) {
	r := mustLoad(t)
	if p, ok := r.Service(rp, "demo-portal"); !ok || len(p.Services) != 1 {
		t.Error("the service is not found")
	}
	for _, c := range [][2]string{{rp, "pid-issuer"}, {"other", "demo-portal"}} {
		if _, ok := r.Service(c[0], c[1]); ok {
			t.Errorf("%v is found", c)
		}
	}
}

func TestCovers(t *testing.T) {
	const (
		use = "            createdAt: *start\n            credentials"
	)
	birthdate := register.UseQuery{CredentialFormat: "dc+sd-jwt", ClaimPath: []any{"birthdate"}}
	r := mustLoad(t)
	for name, c := range map[string]struct {
		id, service string
		q           register.UseQuery
		at          time.Time
		want        bool
	}{
		"registered":        {rp, "demo-portal", birthdate, now, true},
		"any entity":        {"", "", birthdate, now, true},
		"policy":            {rp, "", register.UseQuery{PrivacyPolicy: "https://fikua.com/es/legal/ohvea/privacy/"}, now, true},
		"another policy":    {rp, "", register.UseQuery{PrivacyPolicy: "https://fikua.com/en/legal/ohvea/terms/"}, now, false},
		"another claim":     {rp, "", register.UseQuery{ClaimPath: []any{"email"}}, now, false},
		"another entity":    {pid, "", birthdate, now, false},
		"another service":   {rp, "other", birthdate, now, false},
		"before it started": {rp, "", birthdate, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), false},
	} {
		if got := r.Covers(c.id, c.service, c.q, c.at); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}

	// Both uses of the service read the birthdate.
	end := "            createdAt: *start\n            revokedAt: 2027-02-01T00:00:00Z\n            credentials"
	ended := mustLoad(t, use, end, use, end)
	if !ended.Covers(rp, "", birthdate, now) {
		t.Error("an intended use does not count before its end date")
	}
	if ended.Covers(rp, "", birthdate, now.AddDate(0, 1, 0)) {
		t.Error("an intended use counts after its end date")
	}

	i := strings.LastIndex(string(data.Register), "        status: active")
	raw := slices.Concat(data.Register[:i], []byte("        status: suspended\n        suspendedAt: 2027-01-01T00:00:00Z"), data.Register[i+len("        status: active"):])
	suspended, err := register.Load(raw, registry)
	if err != nil {
		t.Fatal(err)
	}
	if suspended.Covers(rp, "", birthdate, now) {
		t.Error("a suspended service counts")
	}
}
