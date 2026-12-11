// Package schema validates a LoTE against the official ETSI JSON schema of TS
// 119 602 V1.1.1 (Annex A, scheme-explicit binding), embedded as is in files/.
package schema

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed files
var files embed.FS

// The schema documents have no $id; they are registered under these URLs so
// that the $ref of the main schema to rfcs/rfc7517.json resolves between them.
const (
	root     = "https://schemas.fikua.invalid/ts119602/"
	mainFile = "1960201_json_schema.json"
)

var (
	once     sync.Once
	compiled *jsonschema.Schema
	loadErr  error
)

func load() (*jsonschema.Schema, error) {
	once.Do(func() {
		c := jsonschema.NewCompiler()
		c.DefaultDraft(jsonschema.Draft7)
		c.AssertFormat()
		c.AssertContent()
		for _, name := range []string{mainFile, "1960201_json_schema_tie.json", "1960201_json_schema_sie.json", "rfcs/rfc7517.json"} {
			raw, err := fs.ReadFile(files, "files/"+name)
			if err != nil {
				loadErr = err
				return
			}
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
			if err != nil {
				loadErr = fmt.Errorf("schema: %s: %w", name, err)
				return
			}
			if err := c.AddResource(root+name, doc); err != nil {
				loadErr = fmt.Errorf("schema: %s: %w", name, err)
				return
			}
		}
		compiled, loadErr = c.Compile(root + mainFile)
	})
	return compiled, loadErr
}

// Validate checks the JSON document of a LoTE and returns every violation.
func Validate(document []byte) error {
	sch, err := load()
	if err != nil {
		return fmt.Errorf("schema: loading the ETSI schema: %w", err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(document))
	if err != nil {
		return fmt.Errorf("schema: the document is not JSON: %w", err)
	}
	if err := sch.Validate(inst); err != nil {
		return fmt.Errorf("schema: the LoTE does not validate against ETSI TS 119 602: %w", err)
	}
	return nil
}
