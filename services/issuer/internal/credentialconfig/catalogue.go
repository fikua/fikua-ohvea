package credentialconfig

import (
	"strings"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
)

// Schemes reads attestation schemes by id (registryclient.Cache).
type Schemes interface {
	Get(id string) (registryclient.Definition, bool)
}

// Catalogue is what this issuer issues: the issuable schemes of the
// registry, each in every format it supports.
type Catalogue struct {
	schemes  Schemes
	issuable []string
}

// NewCatalogue builds a Catalogue over schemes, limited to the issuable
// scheme ids.
func NewCatalogue(schemes Schemes, issuable []string) *Catalogue {
	return &Catalogue{schemes: schemes, issuable: issuable}
}

// SchemeID returns the scheme id of a credential_configuration_id: the id
// itself for SD-JWT VC, the id without its ".mdoc" suffix for mdoc.
func SchemeID(configID string) string {
	return strings.TrimSuffix(configID, mdocSuffix)
}

const mdocSuffix = ".mdoc"

// Resolve returns the scheme and the format schema of an issuable
// credential_configuration_id.
func (c *Catalogue) Resolve(configID string) (registryclient.Definition, *registryclient.FormatSchema, bool) {
	schemeID := SchemeID(configID)
	if !c.issues(schemeID) {
		return registryclient.Definition{}, nil, false
	}
	def, ok := c.schemes.Get(schemeID)
	if !ok {
		return registryclient.Definition{}, nil, false
	}
	format := registryclient.FormatSDJWTVC
	if strings.HasSuffix(configID, mdocSuffix) {
		format = registryclient.FormatMDoc
	}
	schema := def.Scheme.SchemaFor(format)
	if schema == nil || configurationID(schemeID, format) != configID {
		return registryclient.Definition{}, nil, false
	}
	return def, schema, true
}

// Configurations builds credential_configurations_supported for the
// issuable schemes the registry has.
func (c *Catalogue) Configurations() map[string]Config {
	out := make(map[string]Config)
	for _, id := range c.issuable {
		def, ok := c.schemes.Get(id)
		if !ok {
			continue
		}
		for cid, cfg := range Build(def) {
			out[cid] = cfg
		}
	}
	return out
}

func (c *Catalogue) issues(schemeID string) bool {
	for _, id := range c.issuable {
		if id == schemeID {
			return true
		}
	}
	return false
}
