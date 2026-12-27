// Package credentialconfig converts attestation-registry scheme definitions
// into OID4VCI credential_configurations_supported entries, replacing the
// hardcoded configuration map the Java issuer used to build in
// IssuanceService.buildCredentialConfigurations().
package credentialconfig

import (
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/disclosure"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
)

// Config is one entry of the OID4VCI
// credential_configurations_supported map: credential_metadata.display[] and
// credential_metadata.claims[], each claim keyed by a single-segment path
// with its own display[].
type Config struct {
	Format                      string              `json:"format"`
	Scope                       string              `json:"scope"`
	CryptographicBindingMethods []string            `json:"cryptographic_binding_methods_supported"`
	CredentialSigningAlgValues  []any               `json:"credential_signing_alg_values_supported"`
	ProofTypesSupported         ProofTypesSupported `json:"proof_types_supported"`
	VCT                         string              `json:"vct,omitempty"`
	DocType                     string              `json:"doctype,omitempty"`
	CredentialMetadata          CredentialMetadata  `json:"credential_metadata"`
}

type ProofTypesSupported struct {
	JWT         ProofType  `json:"jwt"`
	Attestation *ProofType `json:"attestation,omitempty"`
}

type ProofType struct {
	ProofSigningAlgValuesSupported []string                 `json:"proof_signing_alg_values_supported"`
	KeyAttestationsRequired        *KeyAttestationsRequired `json:"key_attestations_required,omitempty"`
}

// KeyAttestationsRequired says how the wallet has to protect the keys (OID4VCI
// 1.0 §12.2.4, ARF 3.0 ISSU_27d).
type KeyAttestationsRequired struct {
	KeyStorage         []string `json:"key_storage"`
	UserAuthentication []string `json:"user_authentication"`
	// StatusPeriod is how many seconds the wallet provider has to keep the
	// status of the key store (TS3 §2.4).
	StatusPeriod int64 `json:"preferred_key_storage_status_period,omitempty"`
}

// RequireKeyAttestation makes the wallet attest its keys at one of levels
// (TS3 §2.2.2: both proof types).
func (c *Config) RequireKeyAttestation(levels []string, statusPeriod time.Duration) {
	c.ProofTypesSupported.JWT.KeyAttestationsRequired = &KeyAttestationsRequired{
		KeyStorage: levels, UserAuthentication: levels, StatusPeriod: int64(statusPeriod.Seconds()),
	}
	proof := c.ProofTypesSupported.JWT
	c.ProofTypesSupported.Attestation = &proof
}

// ReusePolicy limits how many times a wallet presents a credential (ETSI TS 119
// 472-3 §4.2.4).
type ReusePolicy struct {
	ID      string         `json:"id"`
	Options []ReuseOptions `json:"options"`
}

// ReuseOptions is one way to do it.
type ReuseOptions struct {
	Details   []string `json:"details"`
	BatchSize int      `json:"batch_size"`
	// Trigger is how many unused credentials are left when the wallet asks for
	// more.
	Trigger int `json:"reissue_trigger_unused"`
}

// UseOnce asks the wallet to present each credential of a batch only once
// (method A of ARF 3.0 ISSU_37).
func (c *Config) UseOnce(batchSize, trigger int) {
	c.CredentialMetadata.ReusePolicy = &ReusePolicy{ID: "arf_annex_ii", Options: []ReuseOptions{
		{Details: []string{"once_only"}, BatchSize: batchSize, Trigger: trigger},
	}}
}

type CredentialMetadata struct {
	// DisclosurePolicy: see package disclosure.
	DisclosurePolicy *disclosure.Policy `json:"embedded_disclosure_policy,omitempty"`
	ReusePolicy      *ReusePolicy       `json:"credential_reuse_policy,omitempty"`
	Display          []Display          `json:"display"`
	Claims           []Claim            `json:"claims"`
}

type Display struct {
	Name        string `json:"name"`
	Locale      string `json:"locale"`
	Description string `json:"description,omitempty"`
}

type Claim struct {
	Path    []string       `json:"path"`
	Display []ClaimDisplay `json:"display,omitempty"`
	// Mandatory (OID4VCI 1.0 Appendix B.2) is true when the issuer always
	// includes the claim: the scheme's presence is mandatory.
	Mandatory bool `json:"mandatory"`
}

type ClaimDisplay struct {
	Name   string `json:"name"`
	Locale string `json:"locale"`
}

// Build converts an attestation-registry scheme into
// credential_configurations_supported entries, keyed by
// credential_configuration_id, for every format the scheme supports.
//
// credential_metadata.claims lists every claim of the format with its full
// path (address.locality is ["address", "locality"]). The forms do not read
// it: they use internal/claimset.
func Build(def registryclient.Definition) map[string]Config {
	out := make(map[string]Config)
	for _, format := range def.Scheme.SupportedFormats {
		schema := def.Scheme.SchemaFor(format)
		if schema == nil {
			continue
		}
		configID := configurationID(def.Scheme.ID, format)
		out[configID] = buildConfig(def, format, schema)
	}
	return out
}

// IDs returns the credential_configuration_id of every format of def, with
// first at the start: a wallet that asks for only one takes that one.
func IDs(def registryclient.Definition, first string) []string {
	ids := []string{first}
	for _, format := range def.Scheme.SupportedFormats {
		id := configurationID(def.Scheme.ID, format)
		if id != first && def.Scheme.SchemaFor(format) != nil {
			ids = append(ids, id)
		}
	}
	return ids
}

// configurationID derives a stable credential_configuration_id from the
// scheme id and format. The scheme id itself (e.g. "urn:eudi:pid:1") is
// reused as-is for the sd-jwt configuration; mdoc gets a distinguishing
// suffix so both configs can coexist in the same
// credential_configurations_supported map.
func configurationID(schemeID string, format registryclient.CredentialFormat) string {
	if format == registryclient.FormatMDoc {
		return schemeID + mdocSuffix
	}
	return schemeID
}

func buildConfig(def registryclient.Definition, format registryclient.CredentialFormat, schema *registryclient.FormatSchema) Config {
	cfg := Config{
		Scope: def.Scheme.ID,
		ProofTypesSupported: ProofTypesSupported{
			JWT: ProofType{ProofSigningAlgValuesSupported: []string{"ES256"}},
		},
		CredentialMetadata: CredentialMetadata{
			Display: []Display{{Name: def.Rulebook.AttestationType, Locale: "en"}},
			Claims:  buildClaims(schema.Claims),
		},
	}

	switch format {
	case registryclient.FormatSDJWTVC:
		cfg.Format = "dc+sd-jwt"
		cfg.CryptographicBindingMethods = []string{"jwk"}
		cfg.CredentialSigningAlgValues = []any{"ES256"}
		cfg.VCT = schema.TypeIdentifier
	case registryclient.FormatMDoc:
		cfg.Format = "mso_mdoc"
		cfg.CryptographicBindingMethods = []string{"cose_key"}
		cfg.CredentialSigningAlgValues = []any{-7} // COSE ES256
		cfg.DocType = schema.TypeIdentifier
	}
	return cfg
}

func buildClaims(claims []registryclient.ClaimDefinition) []Claim {
	out := make([]Claim, 0, len(claims))
	for _, c := range claims {
		out = append(out, Claim{
			Path:      c.Path,
			Display:   []ClaimDisplay{{Name: claimLabel(c.DataIdentifier), Locale: "en"}},
			Mandatory: c.Presence == registryclient.PresenceMandatory,
		})
	}
	return out
}
