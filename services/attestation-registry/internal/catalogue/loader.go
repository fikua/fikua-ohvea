package catalogue

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"

	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/mdoc"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/model"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/sdjwtvc"
)

const (
	// previousDir holds the older versions of the definitions.
	previousDir = "previous"
	// publishedDir holds the schema documents of every version. They are files,
	// and not made from the definition on each request: a change of the code
	// must not change what is published.
	publishedDir = "published"
)

// DocumentNames are the last segments of the addresses of the documents.
var DocumentNames = map[model.CredentialFormat]string{model.FormatSDJWTVC: "type-metadata", model.FormatMDoc: "doctype"}

// Render makes the schema document of one format of def, for its file.
func Render(def model.Definition, format model.CredentialFormat) ([]byte, error) {
	var body any
	var err error
	if format == model.FormatMDoc {
		body, err = mdoc.FromScheme(def)
	} else {
		body, err = sdjwtvc.FromScheme(def)
	}
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(body)
	return append(raw, '\n'), err
}

// documentFile is the name of a schema document in publishedDir. definitionFile
// is <name>.json, or <name>-<version>.json for an older version.
func documentFile(definitionFile, version string, format model.CredentialFormat) string {
	name := strings.TrimSuffix(strings.TrimSuffix(definitionFile, ".json"), "-"+version)
	return name + "-" + version + "." + DocumentNames[format] + ".json"
}

// LoadFS loads every *.json attestation definition found directly under dir
// in the given filesystem (typically an embed.FS over data/attestations), and
// the older versions under dir/previous when there are any.
func LoadFS(filesystem fs.FS, dir string) (*Catalogue, error) {
	published := path.Join(dir, publishedDir)
	current, err := read(filesystem, dir, published)
	if err != nil {
		return nil, err
	}
	previous, err := read(filesystem, path.Join(dir, previousDir), published)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return New(current).WithPrevious(previous)
}

func read(filesystem fs.FS, dir, published string) ([]model.Definition, error) {
	entries, err := fs.ReadDir(filesystem, dir)
	if err != nil {
		return nil, fmt.Errorf("reading attestation definitions dir %q: %w", dir, err)
	}

	definitions := make([]model.Definition, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		path := path.Join(dir, entry.Name())
		raw, err := fs.ReadFile(filesystem, path)
		if err != nil {
			return nil, fmt.Errorf("reading %q: %w", path, err)
		}

		var definition model.Definition
		if err := json.Unmarshal(raw, &definition); err != nil {
			return nil, fmt.Errorf("parsing %q: %w", path, err)
		}
		definition.Documents = map[model.CredentialFormat][]byte{}
		for _, schema := range definition.Scheme.Schemas {
			name := documentFile(entry.Name(), definition.Scheme.Version, schema.Format)
			if definition.Documents[schema.Format], err = fs.ReadFile(filesystem, published+"/"+name); err != nil {
				return nil, fmt.Errorf("a schema document of %q is not published: %w", entry.Name(), err)
			}
		}
		definitions = append(definitions, definition)
	}

	return definitions, nil
}
