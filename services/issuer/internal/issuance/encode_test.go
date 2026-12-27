package issuance

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
)

const ns = "eu.europa.ec.eudi.pid.1"

// pidScheme is a small PID: subject claims of every value type, an address
// object, and issuer claims.
func pidScheme() registryclient.Definition {
	m, o := registryclient.PresenceMandatory, registryclient.PresenceOptional
	must, mustNot := registryclient.DisclosabilityMust, registryclient.DisclosabilityMustNot
	iss := registryclient.SourceIssuer
	return registryclient.Definition{
		Scheme: registryclient.AttestationScheme{ID: "urn:eudi:pid:1", SupportedFormats: []registryclient.CredentialFormat{registryclient.FormatSDJWTVC, registryclient.FormatMDoc},
			Schemas: []registryclient.FormatSchema{{
				Format: registryclient.FormatSDJWTVC, TypeIdentifier: "urn:eudi:pid:1",
				Claims: []registryclient.ClaimDefinition{
					{DataIdentifier: "given_name", Path: []string{"given_name"}, ValueType: registryclient.ValueString, Presence: m, Disclosability: must},
					{DataIdentifier: "birth_date", Path: []string{"birthdate"}, ValueType: registryclient.ValueDate, Presence: m, Disclosability: must},
					{DataIdentifier: "birth_place", Path: []string{"place_of_birth"}, ValueType: registryclient.ValuePlace, Presence: m, Disclosability: must},
					{DataIdentifier: "nationality", Path: []string{"nationalities"}, ValueType: registryclient.ValueCountries, Presence: m, Disclosability: must},
					{DataIdentifier: "portrait", Path: []string{"picture"}, ValueType: registryclient.ValueImage, Presence: m, Disclosability: must, OptOut: true},
					{DataIdentifier: "resident_city", Path: []string{"address", "locality"}, ValueType: registryclient.ValueString, Presence: o, Disclosability: must},
					{DataIdentifier: "resident_country", Path: []string{"address", "country"}, ValueType: registryclient.ValueCountry, Presence: o, Disclosability: mustNot},
					{DataIdentifier: "sex", Path: []string{"sex"}, ValueType: registryclient.ValueInteger, Presence: o, Disclosability: must},
					{DataIdentifier: "issuing_authority", Path: []string{"issuing_authority"}, ValueType: registryclient.ValueString, Presence: m, Disclosability: mustNot, Source: iss},
					{DataIdentifier: "issuing_country", Path: []string{"issuing_country"}, ValueType: registryclient.ValueCountry, Presence: m, Disclosability: mustNot, Source: iss},
				},
			}, {
				Format: registryclient.FormatMDoc, TypeIdentifier: ns,
				Claims: []registryclient.ClaimDefinition{
					{DataIdentifier: "given_name", Path: []string{"given_name"}, ValueType: registryclient.ValueString, Presence: m, Namespace: ns},
					{DataIdentifier: "birth_date", Path: []string{"birth_date"}, ValueType: registryclient.ValueDate, Presence: m, Namespace: ns},
					{DataIdentifier: "birth_place", Path: []string{"place_of_birth"}, ValueType: registryclient.ValuePlace, Presence: m, Namespace: ns},
					{DataIdentifier: "nationality", Path: []string{"nationality"}, ValueType: registryclient.ValueCountries, Presence: m, Namespace: ns},
					{DataIdentifier: "portrait", Path: []string{"portrait"}, ValueType: registryclient.ValueImage, Presence: m, Namespace: ns, OptOut: true},
					{DataIdentifier: "sex", Path: []string{"sex"}, ValueType: registryclient.ValueInteger, Presence: o, Namespace: ns},
					{DataIdentifier: "issuing_authority", Path: []string{"issuing_authority"}, ValueType: registryclient.ValueString, Presence: m, Namespace: ns, Source: iss},
					{DataIdentifier: "issuing_country", Path: []string{"issuing_country"}, ValueType: registryclient.ValueCountry, Presence: m, Namespace: ns, Source: iss},
				},
			}}},
	}
}

// pidCatalogue issues pidScheme in both formats.
type pidCatalogue struct{}

func (pidCatalogue) Resolve(id string) (registryclient.Definition, *registryclient.FormatSchema, bool) {
	def := pidScheme()
	switch id {
	case "urn:eudi:pid:1":
		return def, def.Scheme.SchemaFor(registryclient.FormatSDJWTVC), true
	case "urn:eudi:pid:1.mdoc":
		return def, def.Scheme.SchemaFor(registryclient.FormatMDoc), true
	}
	return registryclient.Definition{}, nil, false
}

func newKey(t *testing.T) *fikuacrypto.SigningKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := fikuacrypto.NewRemote(k, nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testService(t *testing.T) *Service {
	t.Helper()
	key := newKey(t)
	return NewService("https://issuer.test", key, session.NewStore(), NewStore(), nil, nil, Credentials{Catalogue: pidCatalogue{}, Issuer: claimset.Issuer{Authority: "Test PID Provider", Country: "ES"}})
}

func walletTestKey(t *testing.T) jwk.Key {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	j, err := jwk.Import(k)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func subjectInput() map[string]any {
	return map[string]any{"given_name": "Ada", "birth_date": "1990-06-15", "birth_place.country": "ES",
		"birth_place.locality": "Barcelona", "nationality": "ES", "resident_city": "Barcelona", "resident_country": "ES", "sex": 2}
}

// record triggers an issuance and returns the completed data of its record.
func completed(t *testing.T, s *Service) map[string]any {
	t.Helper()
	res, err := s.TriggerIssuance(context.Background(), TriggerIssuanceRequest{CredentialType: "urn:eudi:pid:1", CredentialData: subjectInput()})
	if err != nil {
		t.Fatal(err)
	}
	rec, _ := s.issuances.FindByID(res.IssuanceID)
	data, err := s.credentialData(pidScheme(), rec, s.signerFor("urn:eudi:pid:1"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestTriggerIssuanceChecksTheData(t *testing.T) {
	s := testService(t)
	if _, err := s.TriggerIssuance(context.Background(), TriggerIssuanceRequest{CredentialType: "urn:nope"}); err == nil || !strings.Contains(err.Error(), "does not issue") {
		t.Errorf("unknown type: %v", err)
	}
	_, err := s.TriggerIssuance(context.Background(), TriggerIssuanceRequest{CredentialType: "urn:eudi:pid:1", CredentialData: map[string]any{"given_name": "Ada"}})
	if err == nil || !strings.Contains(err.Error(), "birth_date: required") {
		t.Errorf("missing data: %v", err)
	}
}

// The offer has every format, and the one that was asked for is the first.
func TestTheOfferHasEveryFormat(t *testing.T) {
	const sdjwt, mdoc = "urn:eudi:pid:1", "urn:eudi:pid:1.mdoc"
	for asked, want := range map[string][]string{sdjwt: {sdjwt, mdoc}, mdoc: {mdoc, sdjwt}} {
		s := testService(t)
		res, err := s.TriggerIssuance(context.Background(), TriggerIssuanceRequest{CredentialType: asked, CredentialData: subjectInput()})
		if err != nil {
			t.Fatal(err)
		}
		raw, ok := s.GetCredentialOffer(res.CredentialOfferURI[strings.LastIndex(res.CredentialOfferURI, "/")+1:])
		var offer struct {
			IDs []string `json:"credential_configuration_ids"`
		}
		if err := json.Unmarshal([]byte(raw), &offer); err != nil || !ok || !reflect.DeepEqual(offer.IDs, want) {
			t.Errorf("asked %s: offer = %s (%v), want %v", asked, raw, err, want)
		}
	}
}

func TestSDJWTFollowsTheScheme(t *testing.T) {
	s := testService(t)
	def := pidScheme()
	sdjwtCred, err := s.buildSDJWTCredential(s.issuerKey, walletTestKey(t), def.Scheme.SchemaFor(registryclient.FormatSDJWTVC), completed(t, s), 24*time.Hour, &statusRef{0, "https://issuer.test/status"})
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(sdjwtCred, "~")
	jwtParts := strings.Split(parts[0], ".")
	payloadJSON, _ := base64.RawURLEncoding.DecodeString(jwtParts[1])
	var payload map[string]any
	_ = json.Unmarshal(payloadJSON, &payload)
	if _, ok := payload["sub"]; ok {
		t.Error("sub is a value that every verifier could use to follow the person")
	}
	if payload["vct"] != "urn:eudi:pid:1" || payload["issuing_authority"] != "Test PID Provider" || payload["issuing_country"] != "ES" {
		t.Errorf("payload = %v", payload)
	}
	if exp, iat := payload["exp"].(float64), payload["iat"].(float64); exp-iat != 86400 {
		t.Errorf("validity = %v", exp-iat)
	}
	address := payload["address"].(map[string]any)
	if address["country"] != "ES" || address["_sd"] == nil {
		t.Errorf("address = %v (country visible, locality disclosable)", address)
	}

	disclosed := map[string]any{}
	var elements []any
	for _, d := range parts[1:] {
		if d == "" {
			continue
		}
		raw, _ := base64.RawURLEncoding.DecodeString(d)
		var arr []any
		_ = json.Unmarshal(raw, &arr)
		if len(arr) == 2 {
			elements = append(elements, arr[1])
			continue
		}
		disclosed[arr[1].(string)] = arr[2]
	}
	// Each part of a place is disclosed on its own (PID_21).
	if place := fmt.Sprint(disclosed["place_of_birth"]); strings.Contains(place, "Barcelona") || strings.Contains(place, "country") || !strings.Contains(place, "_sd") {
		t.Errorf("place_of_birth = %s", place)
	}
	if disclosed["country"] != "ES" {
		t.Errorf("no disclosure of the country of birth: %v", disclosed)
	}
	if disclosed["birthdate"] != "1990-06-15" || !reflect.DeepEqual(elements, []any{"ES"}) ||
		disclosed["picture"] != "" || disclosed["sex"] != float64(2) || disclosed["locality"] != "Barcelona" {
		t.Errorf("disclosures = %v", disclosed)
	}
}

func TestMdocFollowsTheScheme(t *testing.T) {
	s := testService(t)
	def := pidScheme()
	cred, err := s.buildMdocCredential(s.issuerKey, walletTestKey(t), def.Scheme.SchemaFor(registryclient.FormatMDoc), completed(t, s), 24*time.Hour, &statusRef{0, "https://issuer.test/status"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(cred)
	if err != nil {
		t.Fatal(err)
	}
	var issuerSigned struct {
		NameSpaces map[string][]cbor.Tag `cbor:"nameSpaces"`
	}
	if err := cbor.Unmarshal(raw, &issuerSigned); err != nil {
		t.Fatal(err)
	}
	values := map[string]any{}
	for _, tag := range issuerSigned.NameSpaces[ns] {
		var item struct {
			ID    string `cbor:"elementIdentifier"`
			Value any    `cbor:"elementValue"`
		}
		if err := cbor.Unmarshal(tag.Content.([]byte), &item); err != nil {
			t.Fatal(err)
		}
		values[item.ID] = item.Value
	}
	if d, ok := values["birth_date"].(cbor.Tag); !ok || d.Number != 1004 {
		t.Errorf("birth_date = %#v, want full-date", values["birth_date"])
	}
	if p, ok := values["portrait"].([]byte); !ok || len(p) != 0 {
		t.Errorf("portrait = %#v, want an empty bstr", values["portrait"])
	}
	if n, ok := values["nationality"].([]any); !ok || n[0] != "ES" {
		t.Errorf("nationality = %#v", values["nationality"])
	}
	if values["sex"] != uint64(2) || values["issuing_authority"] != "Test PID Provider" {
		t.Errorf("values = %#v", values)
	}
}

func TestASchemeSignsWithItsOwnSigner(t *testing.T) {
	def, other := newKey(t), newKey(t)
	s := NewService("https://issuer.test", def, session.NewStore(), NewStore(), nil, nil, Credentials{
		Catalogue: pidCatalogue{},
		Issuer:    claimset.Issuer{Authority: "Default", Country: "ES"},
		BySchemes: map[string]Signer{"urn:fikua:padro:barcelona:1": {Key: other, Issuer: claimset.Issuer{Authority: "PuB-EAA", Country: "ES"}}},
	})
	if got := s.signerFor("urn:fikua:padro:barcelona:1"); got.Key != other || got.Issuer.Authority != "PuB-EAA" {
		t.Errorf("padro signer = %+v", got)
	}
	if got := s.signerFor("urn:eudi:pid:1"); got.Key != def || got.Issuer.Authority != "Default" {
		t.Errorf("pid signer = %+v", got)
	}
	if keys := s.SigningKeys(); len(keys) != 2 || keys[0] != def || keys[1] != other {
		t.Errorf("signing keys = %v", keys)
	}
}

// Two formats are two credentials: with the same entry in the status list, two
// verifiers could know that they saw the same person.
func TestEachFormatHasItsOwnStatus(t *testing.T) {
	s, _ := statusService(t)
	def := pidScheme()
	def.Rulebook.Revocation = "attestation_status_list"
	res, err := s.TriggerIssuance(context.Background(), TriggerIssuanceRequest{CredentialType: "urn:eudi:pid:1", CredentialData: subjectInput()})
	if err != nil {
		t.Fatal(err)
	}
	first, err1 := s.allocateStatus(def, res.IssuanceID)
	second, err2 := s.allocateStatus(def, res.IssuanceID)
	if err1 != nil || err2 != nil || first.idx == second.idx {
		t.Errorf("%+v and %+v, %v, %v", first, second, err1, err2)
	}
}
