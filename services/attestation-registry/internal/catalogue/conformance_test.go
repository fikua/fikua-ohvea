package catalogue_test

import (
	"strings"
	"testing"

	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/catalogue"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/model"
)

// TestAllBundledDefinitionsAreConformant is this registry's publish gate
// (FR-13/FR-14): every bundled definition must pass ARF 3.0 Annex 2 Topic 12
// checks that are verifiable without an external ecosystem-wide registry.
// Fikua has no separate "submit for publication" step — adding a JSON file
// under data/attestations/ and passing this test IS publishing — so this
// test is where the gate lives.
func TestAllBundledDefinitionsAreConformant(t *testing.T) {
	cat := loadBundled(t)
	all := cat.All()
	ids := catalogue.IDCounts(all)

	for _, def := range all {
		if violations := catalogue.ValidateConformance(def, ids); len(violations) != 0 {
			t.Errorf("%s: conformance violations: %v", def.Scheme.ID, violations)
		}
	}
}

// TestBundledDefinitionsUseTheSandboxTrust: this catalogue describes the
// attestations of the Ohvea sandbox. A Relying Party that follows a scheme
// must reach the list that has the sandbox provider, not a list of the real
// ecosystem.
func TestBundledDefinitionsUseTheSandboxTrust(t *testing.T) {
	for _, def := range loadBundled(t).All() {
		id := def.Scheme.ID
		if len(def.Scheme.TrustedAuthorities) == 0 {
			t.Errorf("%s: no trusted authority", id)
		}
		for _, a := range def.Scheme.TrustedAuthorities {
			if !strings.HasPrefix(a.Value, "https://ohvea-trust.fikua.com/lote/") || a.IsLoTE == nil || !*a.IsLoTE {
				t.Errorf("%s: trusted authority %q is not a LoTE of Ohvea", id, a.Value)
			}
		}
		url := def.Rulebook.RevocationListURL
		if def.Rulebook.Revocation == model.RevocationNotApplicableShortLived {
			if url != "" {
				t.Errorf("%s: short-lived, but has a revocation list %q", id, url)
			}
		} else if !strings.HasPrefix(url, "https://ohvea-issuer.fikua.com/") {
			t.Errorf("%s: revocation list %q is not of the Ohvea issuer (ARB_24a)", id, url)
		}
	}
}

// conformantDefinition returns a minimal Definition that ValidateConformance
// accepts outright, so each negative test below only has to break the one
// rule it's checking.
func conformantDefinition() model.Definition {
	return model.Definition{
		Rulebook: model.AttestationRulebook{
			Category:   model.CategoryNonQualifiedEAA,
			Revocation: model.RevocationNotApplicableShortLived,
			// 24h, the VCR_01b ceiling ValidateConformance enforces.
			MaxValiditySeconds: 24 * 60 * 60,
		},
		Scheme: model.AttestationScheme{
			ID:               "urn:fikua:test:1",
			CatalogueID:      "00000000-0000-4000-8000-000000000001",
			AttestationLoS:   model.AssuranceModerate,
			BindingType:      model.BindingKey,
			SupportedFormats: []model.CredentialFormat{model.FormatSDJWTVC},
		},
	}
}

func TestValidateConformanceAcceptsAConformantDefinition(t *testing.T) {
	def := conformantDefinition()
	if violations := catalogue.ValidateConformance(def, map[string]int{def.Scheme.ID: 1}); len(violations) != 0 {
		t.Fatalf("expected no violations, got: %v", violations)
	}
}

func TestValidateConformanceRejectsInvalidAssuranceLevel(t *testing.T) {
	def := conformantDefinition()
	def.Scheme.AttestationLoS = "not-a-real-los"
	violations := catalogue.ValidateConformance(def, map[string]int{def.Scheme.ID: 1})
	if !containsSubstring(violations, "attestationLoS") {
		t.Fatalf("expected an attestationLoS violation, got: %v", violations)
	}
}

func TestValidateConformanceRejectsInvalidBindingType(t *testing.T) {
	def := conformantDefinition()
	def.Scheme.BindingType = "not-a-real-binding"
	violations := catalogue.ValidateConformance(def, map[string]int{def.Scheme.ID: 1})
	if !containsSubstring(violations, "bindingType") {
		t.Fatalf("expected a bindingType violation, got: %v", violations)
	}
}

func TestValidateConformanceRejectsInvalidCategory(t *testing.T) {
	def := conformantDefinition()
	def.Rulebook.Category = "not-a-real-category"
	violations := catalogue.ValidateConformance(def, map[string]int{def.Scheme.ID: 1})
	if !containsSubstring(violations, "category") {
		t.Fatalf("expected a category violation, got: %v", violations)
	}
}

func TestValidateConformanceRejectsW3CFormatForNonEAACategory(t *testing.T) {
	def := conformantDefinition()
	def.Rulebook.Category = model.CategoryQEAA
	def.Scheme.SupportedFormats = []model.CredentialFormat{model.CredentialFormat("jwt_vc_json")}
	violations := catalogue.ValidateConformance(def, map[string]int{def.Scheme.ID: 1})
	if !containsSubstring(violations, "W3C VC") {
		t.Fatalf("expected a W3C VC format violation, got: %v", violations)
	}
}

func TestValidateConformanceRejectsDuplicateSchemeID(t *testing.T) {
	def := conformantDefinition()
	violations := catalogue.ValidateConformance(def, map[string]int{def.Scheme.ID: 2})
	if !containsSubstring(violations, "registered more than once") {
		t.Fatalf("expected a duplicate-id violation, got: %v", violations)
	}
}

func TestValidateConformanceRejectsShortLivedWithoutMaxValidity(t *testing.T) {
	def := conformantDefinition()
	def.Rulebook.MaxValiditySeconds = 0
	violations := catalogue.ValidateConformance(def, map[string]int{def.Scheme.ID: 1})
	if !containsSubstring(violations, "maxValiditySeconds is unset") {
		t.Fatalf("expected a missing-maxValiditySeconds violation, got: %v", violations)
	}
}

func TestValidateConformanceRejectsMaxValidityOverTheShortLivedCeiling(t *testing.T) {
	def := conformantDefinition()
	def.Rulebook.MaxValiditySeconds = 25 * 60 * 60 // over the 24h ceiling
	violations := catalogue.ValidateConformance(def, map[string]int{def.Scheme.ID: 1})
	if !containsSubstring(violations, "exceeds the 24h short-lived ceiling") {
		t.Fatalf("expected a maxValiditySeconds-ceiling violation, got: %v", violations)
	}
}

func TestIDCountsTalliesDuplicates(t *testing.T) {
	defs := []model.Definition{
		{Scheme: model.AttestationScheme{ID: "a"}},
		{Scheme: model.AttestationScheme{ID: "a"}},
		{Scheme: model.AttestationScheme{ID: "b"}},
	}
	counts := catalogue.IDCounts(defs)
	if counts["a"] != 2 || counts["b"] != 1 {
		t.Fatalf("unexpected counts: %+v", counts)
	}
}

func withClaims(claims ...model.ClaimDefinition) model.Definition {
	def := conformantDefinition()
	def.Scheme.Schemas = []model.FormatSchema{{Format: model.FormatSDJWTVC, TypeIdentifier: "urn:fikua:test:1", Claims: claims}}
	return def
}

func TestValidateConformanceChecksClaimFields(t *testing.T) {
	cases := map[string]model.ClaimDefinition{
		"valueType":       {DataIdentifier: "a", ValueType: "blob"},
		"source":          {DataIdentifier: "a", ValueType: model.ValueString, Source: "someone"},
		"needs source":    {DataIdentifier: "a", ValueType: model.ValueString, Value: "x"},
		"not in its enum": {DataIdentifier: "a", ValueType: model.ValueString, Source: model.SourceIssuer, Value: "x", Enum: []string{"y"}},
		"optOut":          {DataIdentifier: "a", ValueType: model.ValueImage, Presence: model.PresenceOptional, OptOut: true},
	}
	for want, claim := range cases {
		def := withClaims(claim)
		if v := catalogue.ValidateConformance(def, map[string]int{def.Scheme.ID: 1}); !containsSubstring(v, want) {
			t.Errorf("%s: expected a violation, got: %v", want, v)
		}
	}
}

func TestValidateConformanceRejectsAClaimThatDiffersBetweenFormats(t *testing.T) {
	def := withClaims(model.ClaimDefinition{DataIdentifier: "a", ValueType: model.ValueDate})
	def.Scheme.Schemas = append(def.Scheme.Schemas, model.FormatSchema{Format: model.FormatMDoc, TypeIdentifier: "t",
		Claims: []model.ClaimDefinition{{DataIdentifier: "a", ValueType: model.ValueString}}})
	if v := catalogue.ValidateConformance(def, map[string]int{def.Scheme.ID: 1}); !containsSubstring(v, "differs") {
		t.Errorf("expected a violation, got: %v", v)
	}
}

func TestValidateConformanceAsksForLengthsAndNestedDisclosure(t *testing.T) {
	def := conformantDefinition()
	def.Scheme.Schemas = []model.FormatSchema{{Format: model.FormatSDJWTVC, Claims: []model.ClaimDefinition{
		{DataIdentifier: "name", Path: []string{"name"}, ValueType: model.ValueString},
		{DataIdentifier: "nationality", Path: []string{"nationalities"}, ValueType: model.ValueCountries},
	}}}
	got := strings.Join(catalogue.ValidateConformance(def, nil), "\n")
	if !strings.Contains(got, "maxLength") || !strings.Contains(got, "elementsDisclosability") {
		t.Errorf("got %s", got)
	}
}

func TestValidateConformanceAsksForThePublicBody(t *testing.T) {
	def := conformantDefinition()
	def.Rulebook.Category = model.CategoryPubEAA
	def.Scheme.Schemas = []model.FormatSchema{{Format: model.FormatSDJWTVC}}
	if got := strings.Join(catalogue.ValidateConformance(def, nil), "\n"); !strings.Contains(got, "issuing_authority_registration_id") {
		t.Errorf("got %s", got)
	}
}
