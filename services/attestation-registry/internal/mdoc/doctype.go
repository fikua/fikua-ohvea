// Package mdoc turns an attestation definition into the description of its
// mdoc document type: the doctype, its namespaces and their data elements
// (TS11 §4.3.4). ISO/IEC TS 23220-2 has no public JSON format for it, so the
// member names are those of this registry.
package mdoc

import (
	"fmt"

	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/model"
)

// DocType describes one mdoc document type.
type DocType struct {
	DocType    string               `json:"docType"`
	Name       string               `json:"name"`
	Version    string               `json:"version"`
	Namespaces map[string][]Element `json:"namespaces"`
}

// Element is one data element of a namespace.
type Element struct {
	Identifier string   `json:"identifier"`
	Encoding   string   `json:"encoding"` // CDDL type
	Mandatory  bool     `json:"mandatory"`
	MaxLength  int      `json:"maxLength,omitempty"`
	Enum       []string `json:"enum,omitempty"`
}

var encodings = map[model.ValueType]string{
	model.ValueString: "tstr", model.ValueDate: "full-date", model.ValueInteger: "uint", model.ValueCountry: "tstr",
	model.ValueCountries: "[+ tstr]", model.ValuePlace: "{+ tstr => tstr}", model.ValueImage: "bstr",
}

// FromScheme describes the mso_mdoc format of def.
func FromScheme(def model.Definition) (*DocType, error) {
	schema := def.Scheme.SchemaFor(model.FormatMDoc)
	if schema == nil {
		return nil, fmt.Errorf("attestation scheme %s has no mso_mdoc format", def.Scheme.ID)
	}
	out := &DocType{DocType: schema.TypeIdentifier, Name: def.Rulebook.AttestationType, Version: def.Scheme.Version, Namespaces: map[string][]Element{}}
	for _, c := range schema.Claims {
		out.Namespaces[c.Namespace] = append(out.Namespaces[c.Namespace], Element{
			Identifier: c.Path[len(c.Path)-1], Encoding: encodings[c.ValueType],
			Mandatory: c.Presence == model.PresenceMandatory, MaxLength: c.MaxLength, Enum: c.Enum,
		})
	}
	return out, nil
}
