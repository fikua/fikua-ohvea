package catalogue

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"

	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/model"
)

// previousDir holds the older versions of the definitions.
const previousDir = "previous"

// LoadFS loads every *.json attestation definition found directly under dir
// in the given filesystem (typically an embed.FS over data/attestations), and
// the older versions under dir/previous when there are any.
func LoadFS(filesystem fs.FS, dir string) (*Catalogue, error) {
	current, err := read(filesystem, dir)
	if err != nil {
		return nil, err
	}
	previous, err := read(filesystem, path.Join(dir, previousDir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return New(current).WithPrevious(previous)
}

func read(filesystem fs.FS, dir string) ([]model.Definition, error) {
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
		definitions = append(definitions, definition)
	}

	return definitions, nil
}
