// Package sdjwtvc converts this registry's internal attestation model into
// SD-JWT VC Type Metadata Documents, as defined by the SD-JWT VC
// specification §"SD-JWT VC Type Metadata"
// (https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-latest.html#name-sd-jwt-vc-type-metadata).
//
// This registry acts as the "Registry" retrieval method described in that
// section: a Consumer that does not resolve `vct` as an HTTPS URL can fetch
// the Type Metadata for a type from here instead, in exactly the format
// defined by the spec — not this registry's own internal JSON shape.
package sdjwtvc

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/model"
)

// TypeMetadata is a Type Metadata Document per the SD-JWT VC "Type Metadata
// Format" section. Only the properties this registry can currently
// populate are included; the spec allows additional properties, and
// consumers must ignore ones they don't understand.
type TypeMetadata struct {
	VCT         string      `json:"vct"`
	Name        string      `json:"name,omitempty"`
	Description string      `json:"description,omitempty"`
	Display     []Display   `json:"display,omitempty"`
	Claims      []ClaimMeta `json:"claims,omitempty"`
}

// Display is one locale's display information for the type, per
// "Display Metadata".
type Display struct {
	Locale      string `json:"locale"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// ClaimMeta is one claim's metadata, per the "Claim Metadata" section.
type ClaimMeta struct {
	// Path has a null for "each element of the list".
	Path      []any               `json:"path"`
	Display   []ClaimDisplay      `json:"display,omitempty"`
	Mandatory bool                `json:"mandatory,omitempty"`
	SD        SelectiveDisclosure `json:"sd,omitempty"`
}

// ClaimDisplay is one locale's display information for a claim, per
// "Claim Display Metadata".
type ClaimDisplay struct {
	Locale      string `json:"locale"`
	Label       string `json:"label"`
	Description string `json:"description,omitempty"`
}

// SelectiveDisclosure is the `sd` property's value, per "Claim Selective
// Disclosure Metadata". Distinct from this registry's internal
// model.Disclosability, whose MUST/MAY/MUST NOT values are Rulebook
// template wording, not the spec's own always/allowed/never vocabulary.
type SelectiveDisclosure string

const (
	SDAlways  SelectiveDisclosure = "always"
	SDAllowed SelectiveDisclosure = "allowed"
	SDNever   SelectiveDisclosure = "never"
)

// FromScheme builds a Type Metadata Document for the SD-JWT VC FormatSchema
// of an attestation definition. Returns an error if the scheme has no
// SD_JWT_VC format — Type Metadata is meaningless for mdoc.
func FromScheme(def model.Definition) (*TypeMetadata, error) {
	schema := def.Scheme.SchemaFor(model.FormatSDJWTVC)
	if schema == nil {
		return nil, errNoSDJWTFormat(def.Scheme.ID)
	}

	claims := make([]ClaimMeta, 0, len(schema.Claims))
	objects := map[string]bool{}
	for _, c := range schema.Claims {
		if len(c.Path) > 1 && !objects[c.Path[0]] {
			objects[c.Path[0]] = true
			claims = append(claims, objectClaim(schema.Claims, c.Path[0]))
		}
		claims = append(claims, ClaimMeta{
			Path:      path(c.Path...),
			Mandatory: c.Presence == model.PresenceMandatory,
			SD:        toSelectiveDisclosure(c.Disclosability),
		})
		claims = append(claims, elements(c)...)
	}

	return &TypeMetadata{
		VCT:         schema.TypeIdentifier,
		Name:        def.Rulebook.AttestationType,
		Description: def.Rulebook.AttestationType,
		Display: []Display{
			{Locale: "en-US", Name: def.Rulebook.AttestationType},
		},
		Claims: claims,
	}, nil
}

func path(names ...string) []any {
	out := make([]any, len(names))
	for i, n := range names {
		out[i] = n
	}
	return out
}

// objectClaim describes the object that holds several claims (address). It is
// a disclosure only when every member is: the issuer cannot hide an object
// with a member that is always visible.
func objectClaim(claims []model.ClaimDefinition, name string) ClaimMeta {
	out := ClaimMeta{Path: path(name), SD: SDAlways}
	for _, c := range claims {
		if len(c.Path) < 2 || c.Path[0] != name {
			continue
		}
		out.Mandatory = out.Mandatory || c.Presence == model.PresenceMandatory
		if c.Disclosability == model.DisclosabilityMustNot {
			out.SD = SDNever
		}
	}
	return out
}

// elements describes what is inside a list or a place (ARB_30).
func elements(c model.ClaimDefinition) []ClaimMeta {
	if c.ElementsDisclosability == "" {
		return nil
	}
	sd := toSelectiveDisclosure(c.ElementsDisclosability)
	if c.ValueType == model.ValueCountries {
		return []ClaimMeta{{Path: append(path(c.Path...), nil), SD: sd}}
	}
	var out []ClaimMeta
	for _, part := range []string{"country", "region", "locality"} {
		out = append(out, ClaimMeta{Path: append(path(c.Path...), part), SD: sd})
	}
	return out
}

// toSelectiveDisclosure maps this registry's Rulebook-template-style
// Disclosability (MUST/MAY/MUST NOT, ARB_30 wording) onto the SD-JWT VC
// spec's own sd vocabulary (always/allowed/never). Empty/unset maps to
// "allowed", the spec's documented default.
func toSelectiveDisclosure(d model.Disclosability) SelectiveDisclosure {
	switch d {
	case model.DisclosabilityMust:
		return SDAlways
	case model.DisclosabilityMustNot:
		return SDNever
	default:
		return SDAllowed
	}
}

// Integrity computes the W3C Subresource Integrity value ("sha256-<base64
// digest>") for metadata's exact JSON encoding, matching what httpapi's
// writeJSON serializes over the wire (json.Encoder, including its trailing
// newline) — so a consumer that fetches the document and checks it against
// the "#integrity=<value>" suffix httpapi appends to Schema.uri (TS11
// §4.3.1/§4.3.2: "the URI MAY be suffixed with #integrity, the value of
// which SHALL be an 'integrity metadata' string as defined in Section 3 of
// [W3C SRI]") sees a match. This is distinct from SD-JWT VC §7's own
// `vct#integrity` token claim, a sibling JSON claim inside the credential
// itself, not a URL fragment — that one is the issuer's responsibility, not
// this registry's. Recompute whenever the served encoding changes.
func Integrity(metadata any) (string, error) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(metadata); err != nil {
		return "", fmt.Errorf("sdjwtvc: encoding type metadata for integrity: %w", err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:]), nil
}

type errNoSDJWTFormat string

func (e errNoSDJWTFormat) Error() string {
	return "attestation scheme " + string(e) + " has no dc+sd-jwt format; Type Metadata is only defined for SD-JWT VC"
}
