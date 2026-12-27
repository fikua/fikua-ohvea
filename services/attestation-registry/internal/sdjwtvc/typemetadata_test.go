package sdjwtvc_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fikua/fikua-ohvea/services/attestation-registry/data/attestations"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/catalogue"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/model"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/sdjwtvc"
)

func loadBundled(t *testing.T) *catalogue.Catalogue {
	t.Helper()
	cat, err := catalogue.LoadFS(attestations.FS, ".")
	if err != nil {
		t.Fatalf("LoadFS: %v", err)
	}
	return cat
}

func TestFromSchemeProducesValidTypeMetadataForPidSdJwt(t *testing.T) {
	cat := loadBundled(t)
	def, err := cat.Get("urn:eudi:pid:1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	tm, err := sdjwtvc.FromScheme(def)
	if err != nil {
		t.Fatalf("FromScheme: %v", err)
	}

	if tm.VCT != "urn:eudi:pid:1" {
		t.Errorf("vct = %q, want urn:eudi:pid:1", tm.VCT)
	}
	if len(tm.Claims) == 0 {
		t.Fatal("expected claims, got none")
	}

	var familyName *sdjwtvc.ClaimMeta
	for i := range tm.Claims {
		if len(tm.Claims[i].Path) == 1 && tm.Claims[i].Path[0] == "family_name" {
			familyName = &tm.Claims[i]
		}
	}
	if familyName == nil {
		t.Fatal("family_name claim not found in Type Metadata")
	}
	if !familyName.Mandatory {
		t.Error("family_name should be mandatory")
	}
	if familyName.SD != sdjwtvc.SDAlways {
		t.Errorf("family_name sd = %q, want always", familyName.SD)
	}
}

func TestFromSchemeMapsDisclosabilityToSpecVocabulary(t *testing.T) {
	cat := loadBundled(t)
	sdOf := func(id string) map[string]sdjwtvc.SelectiveDisclosure {
		def, err := cat.Get(id)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		tm, err := sdjwtvc.FromScheme(def)
		if err != nil {
			t.Fatalf("FromScheme: %v", err)
		}
		out := map[string]sdjwtvc.SelectiveDisclosure{}
		for _, c := range tm.Claims {
			out[strings.Trim(fmt.Sprint(c.Path), "[]")] = c.SD
		}
		return out
	}

	// model.DisclosabilityMustNot ("MUST NOT") must map to the spec's "never".
	if sd := sdOf("urn:fikua:padro:barcelona:1")["issuing_authority"]; sd != sdjwtvc.SDNever {
		t.Errorf("padró: issuing_authority sd = %q, want never", sd)
	}
	// Every claim of a PID is selectively disclosable (ARF 3.0 PID_21).
	for claim, sd := range sdOf("urn:eudi:pid:1") {
		if sd != sdjwtvc.SDAlways {
			t.Errorf("PID: %s sd = %q, want always", claim, sd)
		}
	}
}

func TestFromSchemeFailsForMdocOnlyScheme(t *testing.T) {
	// A hypothetical mdoc-only definition (e.g. mDL, which has no SD-JWT VC
	// form): built by hand since none of our bundled definitions are
	// mdoc-only after the PID sd-jwt+mdoc merge (TS11 §4.3.1 models one
	// attestation type with multiple format Schemas, not one scheme id per
	// format).
	def := model.Definition{
		Rulebook: model.AttestationRulebook{AttestationType: "Hypothetical mdoc-only type"},
		Scheme: model.AttestationScheme{
			ID:               "org.example.mdoc-only.1",
			SupportedFormats: []model.CredentialFormat{model.FormatMDoc},
			Schemas: []model.FormatSchema{
				{Format: model.FormatMDoc, TypeIdentifier: "org.example.mdoc-only.1"},
			},
		},
	}

	_, err := sdjwtvc.FromScheme(def)
	if err == nil {
		t.Fatal("expected an error for a scheme with no dc+sd-jwt format")
	}
	if !strings.Contains(err.Error(), def.Scheme.ID) {
		t.Errorf("error message %q should name the scheme id %q", err.Error(), def.Scheme.ID)
	}
}

func TestIntegrityIsStableAndChangesWithContent(t *testing.T) {
	cat := loadBundled(t)
	def, err := cat.Get("urn:eudi:pid:1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	tm, err := sdjwtvc.FromScheme(def)
	if err != nil {
		t.Fatalf("FromScheme: %v", err)
	}

	first, err := sdjwtvc.Integrity(tm)
	if err != nil {
		t.Fatalf("Integrity: %v", err)
	}
	if !strings.HasPrefix(first, "sha256-") {
		t.Fatalf("Integrity value %q should be prefixed sha256-", first)
	}

	second, err := sdjwtvc.Integrity(tm)
	if err != nil {
		t.Fatalf("Integrity (second call): %v", err)
	}
	if first != second {
		t.Errorf("Integrity should be deterministic for the same content: %q != %q", first, second)
	}

	tm.Name = tm.Name + " (modified)"
	changed, err := sdjwtvc.Integrity(tm)
	if err != nil {
		t.Fatalf("Integrity (modified): %v", err)
	}
	if changed == first {
		t.Error("Integrity should change when the metadata content changes")
	}
}
