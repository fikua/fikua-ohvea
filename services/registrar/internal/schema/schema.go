// Package schema validates an entity of the register against the JSON schema
// of TS5 1.6.1 (Annex A.1), embedded as is in files/.
//
// The schema declares most members of a service (intendedUses, entitlements,
// status...) next to "properties" and not inside, so it does not check them,
// and it has no "required". Validate checks those members against their own
// definitions; package register checks what must be present.
package schema

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed files/ts5-json-common-rp-data-model.json
var document []byte

const url = "http://data.europa.eu/eudi/walletrelyingparty.json" // NOSONAR: a registered URI (identifier), not a location

// compile reads the schema and moves the misplaced members of
// WalletRelyingPartyService into its "properties".
var compile = sync.OnceValues(func() (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(document))
	if err != nil {
		return nil, err
	}
	root := doc.(map[string]any)
	// "https://json-schema.org" is not the URI of any draft.
	delete(root, "$schema")
	service := root["$defs"].(map[string]any)["WalletRelyingPartyService"].(map[string]any)
	properties := service["properties"].(map[string]any)
	for name, member := range service {
		if name != "type" && name != "properties" {
			properties[name] = member
			delete(service, name)
		}
	}
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	c.AssertFormat()
	if err := c.AddResource(url, doc); err != nil {
		return nil, err
	}
	return c.Compile(url)
})

// Validate checks the JSON of v, a WalletRelyingParty.
func Validate(v any) error {
	sch, err := compile()
	if err != nil {
		return fmt.Errorf("schema: loading the TS5 schema: %w", err)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("schema: %w", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		return fmt.Errorf("schema: %w", err)
	}
	if err := sch.Validate(inst); err != nil {
		return fmt.Errorf("schema: the entity does not validate against TS5: %w", err)
	}
	return nil
}
