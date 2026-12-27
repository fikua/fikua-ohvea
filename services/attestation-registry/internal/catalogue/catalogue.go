// Package catalogue loads and serves the Catalogue of Attestations (ARF 3.0 /
// TS11 §4): the in-memory registry of AttestationDefinitions, keyed by
// scheme ID.
package catalogue

import (
	"fmt"
	"slices"
	"strings"

	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/model"
)

// Catalogue is an in-memory, read-only registry of attestation definitions.
type Catalogue struct {
	byID     map[string]model.Definition
	previous map[string]model.Definition // by id + "@" + version
}

// New builds a Catalogue from a list of definitions, indexed by scheme ID.
func New(definitions []model.Definition) *Catalogue {
	byID := make(map[string]model.Definition, len(definitions))
	for _, d := range definitions {
		byID[d.Scheme.ID] = d
	}
	return &Catalogue{byID: byID, previous: map[string]model.Definition{}}
}

// WithPrevious keeps older versions of the definitions: their documents stay
// at their addresses (ARB_21), but they are not in the lists.
func (c *Catalogue) WithPrevious(definitions []model.Definition) (*Catalogue, error) {
	for _, d := range definitions {
		current, ok := c.byID[d.Scheme.ID]
		if !ok {
			return nil, fmt.Errorf("previous version of %q, which is not registered", d.Scheme.ID)
		}
		if current.Scheme.Version == d.Scheme.Version {
			return nil, fmt.Errorf("version %s of %q is the current one and a previous one", d.Scheme.Version, d.Scheme.ID)
		}
		c.previous[d.Scheme.ID+"@"+d.Scheme.Version] = d
	}
	return c, nil
}

// Version returns one version of a definition, the current one or an older one.
func (c *Catalogue) Version(schemeID, version string) (model.Definition, error) {
	d, err := c.Get(schemeID)
	if err != nil {
		return model.Definition{}, err
	}
	if d.Scheme.Version == version {
		return d, nil
	}
	if d, ok := c.previous[schemeID+"@"+version]; ok {
		return d, nil
	}
	return model.Definition{}, fmt.Errorf("no version %q of %q", version, schemeID)
}

// Get returns the definition registered under schemeID, or an error if none
// exists.
func (c *Catalogue) Get(schemeID string) (model.Definition, error) {
	d, ok := c.byID[schemeID]
	if !ok {
		return model.Definition{}, fmt.Errorf("no attestation definition registered for id %q", schemeID)
	}
	return d, nil
}

// All returns every registered definition, ordered by scheme ID.
func (c *Catalogue) All() []model.Definition {
	all := make([]model.Definition, 0, len(c.byID))
	for _, d := range c.byID {
		all = append(all, d)
	}
	slices.SortFunc(all, func(a, b model.Definition) int { return strings.Compare(a.Scheme.ID, b.Scheme.ID) })
	return all
}
