package claimset

import (
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
)

func testScheme() registryclient.Definition {
	m := registryclient.PresenceMandatory
	o := registryclient.PresenceOptional
	return registryclient.Definition{
		Rulebook: registryclient.AttestationRulebook{AttestationType: "PID"},
		Scheme: registryclient.AttestationScheme{ID: "urn:eudi:pid:1", Schemas: []registryclient.FormatSchema{{
			Format: registryclient.FormatSDJWTVC,
			Claims: []registryclient.ClaimDefinition{
				{DataIdentifier: "given_name", Path: []string{"given_name"}, ValueType: registryclient.ValueString, Presence: m},
				{DataIdentifier: "birth_date", Path: []string{"birthdate"}, ValueType: registryclient.ValueDate, Presence: m},
				{DataIdentifier: "birth_place", Path: []string{"place_of_birth"}, ValueType: registryclient.ValuePlace, Presence: m},
				{DataIdentifier: "nationality", Path: []string{"nationalities"}, ValueType: registryclient.ValueCountries, Presence: m},
				{DataIdentifier: "portrait", Path: []string{"picture"}, ValueType: registryclient.ValueImage, Presence: m, OptOut: true},
				{DataIdentifier: "sex", Path: []string{"sex"}, ValueType: registryclient.ValueInteger, Presence: o, Enum: []string{"1", "2"}},
				{DataIdentifier: "issuing_authority", Path: []string{"issuing_authority"}, ValueType: registryclient.ValueString, Presence: m, Source: registryclient.SourceIssuer},
				{DataIdentifier: "issuing_country", Path: []string{"issuing_country"}, ValueType: registryclient.ValueCountry, Presence: m, Source: registryclient.SourceIssuer},
				{DataIdentifier: "issuance_date", Path: []string{"date_of_issuance"}, ValueType: registryclient.ValueDate, Presence: o, Source: registryclient.SourceIssuer},
				{DataIdentifier: "expiry_date", Path: []string{"date_of_expiry"}, ValueType: registryclient.ValueDate, Presence: o, Source: registryclient.SourceIssuer},
				{DataIdentifier: "trust_anchor", Path: []string{"trust_anchor"}, ValueType: registryclient.ValueString, Presence: o, Source: registryclient.SourceIssuer},
				{DataIdentifier: "attestation_legal_category", Path: []string{"attestation_legal_category"}, ValueType: registryclient.ValueString, Presence: o, Source: registryclient.SourceIssuer, Value: "PID"},
			},
		}}},
	}
}

func TestSubjectFieldsLeaveOutIssuerClaimsAndThePortrait(t *testing.T) {
	var ids []string
	for _, f := range SubjectFields(testScheme()) {
		ids = append(ids, f.ID)
	}
	if got := strings.Join(ids, ","); got != "given_name,birth_date,birth_place,nationality,sex" {
		t.Errorf("fields = %s", got)
	}
}

func TestParseTypesTheValues(t *testing.T) {
	data, err := Parse(SubjectFields(testScheme()), map[string]string{
		"given_name": " Ada ", "birth_date": "1990-06-15", "birth_place.locality": "Barcelona",
		"birth_place.country": "es", "nationality": "es, fr", "sex": "2", "issuing_authority": "forged",
	})
	if err != nil {
		t.Fatal(err)
	}
	place := data["birth_place"].(map[string]string)
	nat := data["nationality"].([]string)
	if data["given_name"] != "Ada" || place["country"] != "ES" || place["locality"] != "Barcelona" ||
		len(nat) != 2 || nat[1] != "FR" || data["sex"] != 2 {
		t.Errorf("data = %#v", data)
	}
	if _, ok := data["issuing_authority"]; ok {
		t.Error("an issuer claim must not be taken from the input")
	}
}

func TestParseReportsEveryProblem(t *testing.T) {
	_, err := Parse(SubjectFields(testScheme()), map[string]string{
		"birth_date": "15/06/1990", "nationality": "Spain", "sex": "7", "birth_place.country": "ESP",
	})
	var ie *InputError
	if !errors.As(err, &ie) {
		t.Fatalf("err = %v", err)
	}
	for _, id := range []string{"given_name", "birth_date", "nationality", "sex", "birth_place"} {
		if ie.Problems[id] == "" {
			t.Errorf("no problem for %s: %v", id, ie.Problems)
		}
	}
}

func TestParseLimitsTheText(t *testing.T) {
	input := map[string]string{"given_name": strings.Repeat("à", 150), "birth_date": "1990-06-15", "nationality": "ES",
		"birth_place.locality": strings.Repeat("à", 150)}
	if _, err := Parse(SubjectFields(testScheme()), input); err != nil {
		t.Errorf("150 characters: %v", err)
	}
	for name, field := range map[string]string{"given_name": "given_name", "birth_place.locality": "birth_place"} {
		long := maps.Clone(input)
		long[name] += "à"
		_, err := Parse(SubjectFields(testScheme()), long)
		var ie *InputError
		if !errors.As(err, &ie) || len(ie.Problems) != 1 || ie.Problems[field] != tooLong {
			t.Errorf("151 characters in %s: %v", name, err)
		}
	}
}

func TestCompleteAddsTheIssuerValues(t *testing.T) {
	now := time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)
	subject := map[string]any{"given_name": "Ada", "birth_date": "1990-06-15", "birth_place": map[string]string{"country": "ES"}, "nationality": []string{"ES"}, "issuing_authority": "forged"}
	out, err := Complete(testScheme(), subject, Issuer{Authority: "Sandbox PID Provider (TEST)", Country: "ES"}, "record-1", now)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"issuing_authority": "Sandbox PID Provider (TEST)", "issuing_country": "ES", "issuance_date": "2026-12-12",
		"expiry_date": "2027-12-12", "attestation_legal_category": "PID", "portrait": ""}
	for k, v := range want {
		if out[k] != v {
			t.Errorf("%s = %v, want %v", k, out[k], v)
		}
	}
	if _, ok := out["trust_anchor"]; ok {
		t.Error("an optional issuer claim with no value must be left out")
	}
	if subject["issuing_authority"] != "forged" {
		t.Error("Complete must not change its input")
	}
}

func TestCompleteRefusesAMissingMandatoryClaim(t *testing.T) {
	if _, err := Complete(testScheme(), map[string]any{"given_name": "Ada"}, Issuer{Authority: "A", Country: "ES"}, "record-1", time.Now()); err == nil || !strings.Contains(err.Error(), "birth_date") {
		t.Errorf("err = %v", err)
	}
}

func TestValidityFollowsTheRulebook(t *testing.T) {
	def := testScheme()
	if Validity(def) != DefaultValidity {
		t.Error("default validity")
	}
	def.Rulebook.MaxValiditySeconds = 86400
	if Validity(def) != 24*time.Hour {
		t.Error("rulebook validity")
	}
}

func TestTheDocumentNumberIsOfTheRecord(t *testing.T) {
	if a := documentNumber("a"); len(a) != 16 || a != documentNumber("a") || a == documentNumber("b") {
		t.Errorf("document number = %q", a)
	}
}
