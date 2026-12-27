// Package claimset turns an attestation scheme of the registry into the
// data an issuance needs: the fields a person fills in, the parsing and
// checking of what they enter, and the values the issuer adds itself.
//
// Credential data is keyed by the registry's data identifier (given_name,
// birth_date, birth_place...), not by a format's claim path. One record can
// then be issued in every format of its scheme: the SD-JWT VC and mdoc
// builders map each data identifier to their own path and encoding.
package claimset

import (
	"crypto/sha256"
	"encoding/base32"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
)

// The parts of a place value (ValuePlace), CIR 2024/2977 birth_place.
var placeParts = []string{"country", "region", "locality"}

// MaxText is the longest text of a claim, in characters: the PID rulebook
// (§3.1.2) limits each mdoc tstr to 150. One record is issued in every format,
// so the limit is the same for all.
const MaxText = 150

const tooLong = "must have 150 characters or fewer"

// Field is one input a person fills in for a credential.
type Field struct {
	ID       string                   `json:"id"`
	Label    string                   `json:"label"`
	Type     registryclient.ValueType `json:"type"`
	Required bool                     `json:"required"`
	Enum     []string                 `json:"enum,omitempty"`
}

// PlaceParts returns the input names of the parts of a place field.
func (f Field) PlaceParts() []string {
	out := make([]string, len(placeParts))
	for i, p := range placeParts {
		out[i] = f.ID + "." + p
	}
	return out
}

// claims returns the claims of every format of def, one per data
// identifier, in the order of the first format that has them.
func claims(def registryclient.Definition) []registryclient.ClaimDefinition {
	seen := map[string]bool{}
	var out []registryclient.ClaimDefinition
	for _, schema := range def.Scheme.Schemas {
		for _, c := range schema.Claims {
			if !seen[c.DataIdentifier] {
				seen[c.DataIdentifier] = true
				out = append(out, c)
			}
		}
	}
	return out
}

// SubjectFields returns the fields a person fills in for def: every claim
// the subject supplies, except an image (the portrait), which this lab does
// not collect: the person opts out and the issuer sets it empty.
func SubjectFields(def registryclient.Definition) []Field {
	var out []Field
	for _, c := range claims(def) {
		if c.FromIssuer() || c.ValueType == registryclient.ValueImage {
			continue
		}
		out = append(out, Field{
			ID:       c.DataIdentifier,
			Label:    Label(c.DataIdentifier),
			Type:     c.ValueType,
			Required: c.Presence == registryclient.PresenceMandatory && !c.OptOut,
			Enum:     c.Enum,
		})
	}
	return out
}

// Label turns a data identifier into a label: "birth_place" -> "Birth Place".
func Label(dataIdentifier string) string {
	words := strings.Split(dataIdentifier, "_")
	for i, w := range words {
		if w != "" {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

// InputError lists what is wrong with the entered data, by field ID.
type InputError struct {
	Problems map[string]string
}

func (e *InputError) Error() string {
	ids := make([]string, 0, len(e.Problems))
	for id := range e.Problems {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = id + ": " + e.Problems[id]
	}
	return "invalid credential data: " + strings.Join(parts, "; ")
}

var (
	dateRE    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	countryRE = regexp.MustCompile(`^[A-Z]{2}$`)
)

// Parse reads the entered data for fields. input holds text values by
// input name: a field's ID, or ID.country / ID.region / ID.locality for a
// place. A countries value is a list separated by commas or spaces. Only
// the fields' inputs are read: anything else in input is ignored. It
// returns the typed values by data identifier, or an *InputError.
func Parse(fields []Field, input map[string]string) (map[string]any, error) {
	data := map[string]any{}
	problems := map[string]string{}
	for _, f := range fields {
		value, problem := parseField(f, input)
		switch {
		case problem != "":
			problems[f.ID] = problem
		case value == nil && f.Required:
			problems[f.ID] = "required"
		case value != nil:
			data[f.ID] = value
		}
	}
	if len(problems) > 0 {
		return nil, &InputError{Problems: problems}
	}
	return data, nil
}

// parseField returns the typed value of one field, nil when it is empty,
// or a problem.
func parseField(f Field, input map[string]string) (any, string) {
	if f.Type == registryclient.ValuePlace {
		return parsePlace(f, input)
	}
	raw := strings.TrimSpace(input[f.ID])
	if raw == "" {
		return nil, ""
	}
	if len(f.Enum) > 0 && !contains(f.Enum, raw) {
		return nil, "not an allowed value"
	}
	return parseScalar(f.Type, raw)
}

// parsePlace reads the parts of a place: at least one, the country as an
// ISO 3166-1 alpha-2 code.
func parsePlace(f Field, input map[string]string) (any, string) {
	place := map[string]string{}
	for i, name := range f.PlaceParts() {
		if v := strings.TrimSpace(input[name]); v != "" {
			if utf8.RuneCountInString(v) > MaxText {
				return nil, tooLong
			}
			place[placeParts[i]] = v
		}
	}
	if len(place) == 0 {
		return nil, ""
	}
	if c, ok := place["country"]; ok {
		c = strings.ToUpper(c)
		if !countryRE.MatchString(c) {
			return nil, "country must be an ISO 3166-1 alpha-2 code"
		}
		place["country"] = c
	}
	return place, ""
}

// parseScalar reads one non-empty text value of type t.
func parseScalar(t registryclient.ValueType, raw string) (any, string) {
	switch t {
	case registryclient.ValueDate:
		if _, err := time.Parse(time.DateOnly, raw); err != nil || !dateRE.MatchString(raw) {
			return nil, "must be a date YYYY-MM-DD"
		}
		return raw, ""
	case registryclient.ValueInteger:
		n, err := strconv.Atoi(raw)
		if err != nil {
			return nil, "must be a whole number"
		}
		return n, ""
	case registryclient.ValueCountry:
		c := strings.ToUpper(raw)
		if !countryRE.MatchString(c) {
			return nil, "must be an ISO 3166-1 alpha-2 code"
		}
		return c, ""
	case registryclient.ValueCountries:
		return parseCountries(raw)
	default:
		if utf8.RuneCountInString(raw) > MaxText {
			return nil, tooLong
		}
		return raw, ""
	}
}

// parseCountries reads a list of country codes separated by commas,
// semicolons or spaces.
func parseCountries(raw string) (any, string) {
	var list []string
	for _, c := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		c = strings.ToUpper(c)
		if !countryRE.MatchString(c) {
			return nil, "each entry must be an ISO 3166-1 alpha-2 code"
		}
		list = append(list, c)
	}
	return list, ""
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Issuer is what the issuer itself puts in a credential.
type Issuer struct {
	// Authority is issuing_authority: the organization name of the
	// issuer's signing certificate.
	Authority string
	// Country is issuing_country: the country of that certificate.
	Country string
	// RegistrationID is iss_reg_id (ETSI TS 119 472-1 §5.2.4.1): the
	// organizationIdentifier of that certificate. Empty when it has none.
	RegistrationID string
}

// DefaultValidity is the validity of an attestation whose rulebook sets no
// maximum.
const DefaultValidity = 365 * 24 * time.Hour

// Validity is how long an attestation of def stays valid.
func Validity(def registryclient.Definition) time.Duration {
	if s := def.Rulebook.MaxValiditySeconds; s > 0 {
		return time.Duration(s) * time.Second
	}
	return DefaultValidity
}

// Complete returns subject data plus every value the issuer supplies:
// fixed values of the scheme, issuing_authority, issuing_country,
// issuance_date, expiry_date and document_number when the scheme gives
// them to the issuer, and an empty value for an opted-out claim. A
// mandatory claim that is still missing is an error. subject is not
// changed. record is the issuance: its credentials have the same values, in
// every format.
func Complete(def registryclient.Definition, subject map[string]any, iss Issuer, record string, now time.Time) (map[string]any, error) {
	out := make(map[string]any, len(subject)+8)
	for k, v := range subject {
		out[k] = v
	}
	var missing []string
	for _, c := range claims(def) {
		if _, ok := out[c.DataIdentifier]; ok && !c.FromIssuer() {
			continue
		}
		if c.FromIssuer() {
			delete(out, c.DataIdentifier) // never taken from the subject
			if v, ok := issuerValue(c, def, iss, record, now); ok {
				out[c.DataIdentifier] = v
			}
		} else if c.OptOut {
			out[c.DataIdentifier] = ""
		}
		if _, ok := out[c.DataIdentifier]; !ok && c.Presence == registryclient.PresenceMandatory {
			missing = append(missing, c.DataIdentifier)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("claimset: no value for the mandatory claims %s", strings.Join(missing, ", "))
	}
	return out, nil
}

func issuerValue(c registryclient.ClaimDefinition, def registryclient.Definition, iss Issuer, record string, now time.Time) (any, bool) {
	if c.Value != "" {
		return c.Value, true
	}
	switch c.DataIdentifier {
	case "issuing_authority":
		return iss.Authority, iss.Authority != ""
	case "issuing_country":
		return iss.Country, iss.Country != ""
	case "issuing_authority_registration_id":
		return iss.RegistrationID, iss.RegistrationID != ""
	case "issuance_date":
		return now.UTC().Format(time.DateOnly), true
	case "expiry_date":
		return now.Add(Validity(def)).UTC().Format(time.DateOnly), true
	case "document_number":
		return documentNumber(record), true
	}
	return nil, false
}

// documentNumber is the number the issuer assigns to the credential of a record
// (CIR 2024/2977 Annex, document_number). The id of the record is random, and
// the number does not reveal it.
func documentNumber(record string) string {
	sum := sha256.Sum256([]byte("document_number:" + record))
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(sum[:10])
}
