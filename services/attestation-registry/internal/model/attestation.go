// Package model defines the ARF 3.0 / ETSI TS 119 472 attestation data model:
// a human-readable AttestationRulebook paired with a machine-readable
// AttestationScheme, following the Attestation Rulebooks Catalog and TS11
// (Catalogue of Attributes and Catalogue of Attestations) conventions.
package model

// TrustAuthority resolves the trust framework applicable to an attestation
// scheme (ARF 3.0 / TS11 §4.3.3, OpenID4VP §6.1.1 trust mechanisms).
type TrustAuthority struct {
	FrameworkType TrustFrameworkType `json:"frameworkType"`
	Value         string             `json:"value"`
	IsLoTE        *bool              `json:"isLoTE,omitempty"`
}

// ClaimDefinition is the format-specific encoding of one attribute within an
// AttestationScheme, per Rulebook template §3 tables. Path addresses the
// claim (dot-notation segments for SD-JWT VC nesting, e.g. ["address",
// "locality"]; a single segment for mdoc namespace elements). Namespace and
// Disclosability are mutually exclusive: mdoc claims carry a namespace,
// SD-JWT VC claims carry a disclosability requirement (ARB_30).
type ClaimDefinition struct {
	DataIdentifier string         `json:"dataIdentifier"`
	Path           []string       `json:"path"`
	DataType       string         `json:"dataType"`
	Presence       Presence       `json:"presence"`
	Namespace      string         `json:"namespace,omitempty"`
	Disclosability Disclosability `json:"disclosability,omitempty"`
	// Enum restricts the claim's value to this fixed set, when the
	// Rulebook or an external spec (e.g. ETSI TS 119 472-1's fixed
	// "PID"/"QEAA"/... category-style values) mandates specific literal
	// values rather than a free-form DataType. Empty when unconstrained.
	Enum []string `json:"enum,omitempty"`
	// ValueType is the shape of the value, in a form a program can use
	// (DataType is prose for people). One data identifier has the same
	// ValueType in every format of a scheme.
	ValueType ValueType `json:"valueType"`
	// Source says who supplies the value: the subject (the default, empty)
	// or the issuer (metadata such as issuing_authority, issuance_date, or
	// a value the scheme fixes). An issuer never asks the subject for an
	// issuer-sourced claim.
	Source ClaimSource `json:"source,omitempty"`
	// Value is the fixed value of an issuer-sourced claim, when the scheme
	// sets one (for example attestation_legal_category = "PID").
	Value string `json:"value,omitempty"`
	// OptOut marks a mandatory claim that the subject may decline; the
	// issuer then sets it empty (CIR 2024/2977 Annex, portrait).
	OptOut bool `json:"optOut,omitempty"`
	// MaxLength is the longest value of a text, in characters (ARB_06). For a
	// place it applies to each part.
	MaxLength int `json:"maxLength,omitempty"`
	// ElementsDisclosability says whether each element of a list, or each
	// member of a place, can be disclosed on its own (ARB_30).
	ElementsDisclosability Disclosability `json:"elementsDisclosability,omitempty"`
}

// FormatSchema is this registry's own internal, richer representation of one
// issuance format's claim set — NOT the TS11 §4.3.2 Schema sub-class itself.
// TS11's Schema is just {formatIdentifier, uri}, a pointer to an external,
// format-native document (SD-JWT VC Type Metadata, ISO 23220-2 DocType, ...)
// served as an appendix of the Attestation Rulebook (§4.3.4); this struct is
// the source data internal/sdjwtvc.FromScheme (and, when built, an
// ISO 23220-2 generator) renders into that document. internal/httpapi
// projects AttestationScheme.Schemas into the spec-shaped {formatIdentifier,
// uri} pairs at the HTTP boundary, where the uri can be computed from the
// request's host — see httpapi.schemaURIs.
//
// TypeIdentifier is the `vct` for FormatSDJWTVC or the mdoc doctype for
// FormatMDoc (TS11 §4.3.4).
type FormatSchema struct {
	Format         CredentialFormat  `json:"format"`
	TypeIdentifier string            `json:"typeIdentifier"`
	Claims         []ClaimDefinition `json:"claims"`
}

// Claim looks up a claim definition by its data identifier. Returns nil if
// not found.
func (s FormatSchema) Claim(dataIdentifier string) *ClaimDefinition {
	for i := range s.Claims {
		if s.Claims[i].DataIdentifier == dataIdentifier {
			return &s.Claims[i]
		}
	}
	return nil
}

// AttestationScheme is the ARF 3.0 / TS11 §4.3.1 SchemaMeta: the
// machine-readable attestation schema. Pairs with a human-readable
// AttestationRulebook via RulebookURI. Schemas carries the claim content
// this registry keeps internally, per format — see FormatSchema's doc
// comment for how that differs from, and is projected into, TS11's own
// Schema sub-class ({formatIdentifier, uri}) at the HTTP layer.
type AttestationScheme struct {
	// ID is this registry's lookup/URL identifier — a human-readable value
	// (a vct or mdoc doctype), used in GET /api/v1/schemes/{id}. TS11
	// §4.3.1 instead specifies SchemaMeta.id as an opaque UUID assigned by
	// the catalogue provider at registration time; CatalogueID carries
	// that. This registry deliberately keeps ID as the primary lookup key
	// since it has no external registration workflow (there is no separate
	// "the Commission assigns you a UUID" step here) and a human-readable
	// URL is far more usable for a small, internally-run registry — see
	// docs/compliance/*.md for the full rationale.
	ID                 string             `json:"id"`
	CatalogueID        string             `json:"catalogueId,omitempty"`
	Version            string             `json:"version"`
	RulebookURI        string             `json:"rulebookUri,omitempty"`
	TrustedAuthorities []TrustAuthority   `json:"trustedAuthorities,omitempty"`
	AttestationLoS     AssuranceLevel     `json:"attestationLoS"`
	BindingType        BindingType        `json:"bindingType"`
	SupportedFormats   []CredentialFormat `json:"supportedFormats"`
	Schemas            []FormatSchema     `json:"schemas"`
}

// SchemaFor returns the FormatSchema for the given format. Returns nil if the
// scheme does not support that format.
func (s AttestationScheme) SchemaFor(format CredentialFormat) *FormatSchema {
	for i := range s.Schemas {
		if s.Schemas[i].Format == format {
			return &s.Schemas[i]
		}
	}
	return nil
}

// AttestationRulebook is the human-readable Attestation Rulebook metadata
// (ARF 3.0 / TS11 §4.2, CIR for EAAs Art. 8). It mirrors the required
// elements of the Attestation Rulebook template without transcribing the
// full prose document — DocumentURI points at that.
//
// https://github.com/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog/blob/main/template/attestation-rulebook-template.md
type AttestationRulebook struct {
	AttestationType string              `json:"attestationType"`
	Status          string              `json:"status"`
	Version         string              `json:"version"`
	Contact         string              `json:"contact,omitempty"`
	LegalBasis      []string            `json:"legalBasis,omitempty"`
	Category        AttestationCategory `json:"category,omitempty"`
	DocumentURI     string              `json:"documentUri,omitempty"`
	// Revocation is SHALL-required by the Rulebook template §6: every
	// Rulebook must state whether attestations are short-lived enough that
	// revocation is never necessary, or which revocation mechanism applies.
	Revocation RevocationMethod `json:"revocation,omitempty"`
	// MaxValiditySeconds is the maximum technical validity (issued-token
	// exp minus iat/nbf) an issuer of this attestation type may set.
	// Required when Revocation is RevocationNotApplicableShortLived: ARF
	// 3.0 Topic 7 VCR_01b's "short-lived, so revocation is never
	// necessary" basis is only valid for a validity period of 24 hours or
	// less (ETSI EN 319 411-1 V1.4.1 REV-6.2.4-03A) — this field is what
	// makes that claim verifiable instead of asserted. This is the
	// technical/protocol validity (the SD-JWT `exp` claim an issuer sets),
	// distinct from any administrative validity claim a Rulebook may also
	// model (e.g. the PID Rulebook's own `date_of_expiry` domain claim).
	MaxValiditySeconds int64 `json:"maxValiditySeconds,omitempty"`
	// RevocationListURL is the domain/URL at which Relying Parties can
	// retrieve the relevant Attestation Status List or Attestation
	// Revocation List, SHALL-required by §6 for revocable attestations.
	// Empty when Revocation is RevocationNotApplicableShortLived.
	RevocationListURL string `json:"revocationListUrl,omitempty"`
	// TrustAnchorDescription is the §5 (Trust anchors) prose: how a Relying
	// Party obtains and uses the trust anchor to verify this attestation
	// type. SHOULD-required for non-qualified EAAs (ARB_26); PIDs/QEAAs/
	// Pub-EAAs instead rely on the LoTL/Trusted List mechanism described in
	// ARF §6.6.3.6 and referenced via Scheme.TrustedAuthorities.
	TrustAnchorDescription string `json:"trustAnchorDescription,omitempty"`
	// ProximityUseCaseAnalysis is ARB_02's required documented analysis of
	// whether this attestation type must be presentable when Wallet Unit
	// and Relying Party are in proximity without internet connectivity —
	// if so, the Rulebook SHALL specify mso_mdoc as a supported format,
	// since OpenID4VP (the only presentation protocol for SD-JWT VC/W3C VC)
	// cannot be used offline. ARB_02 requires the analysis to be performed
	// and documented, not merely that the conclusion happen to be correct —
	// this field is where that documented conclusion lives.
	ProximityUseCaseAnalysis string `json:"proximityUseCaseAnalysis,omitempty"`
	// DataSeparationStatement is eIDAS 2.0 Art. 45h's SHALL requirement
	// (applies to qualified AND non-qualified EAA providers alike): "shall
	// not combine personal data relating to the provision of those
	// services with personal data from any other services offered by them
	// or their commercial partners... kept logically separate." A Rulebook
	// for a type touching personal data should state how the issuer meets
	// this — who the issuer/processor are and what separation applies.
	DataSeparationStatement string `json:"dataSeparationStatement,omitempty"`
}

// Definition is one catalogue entry: the pairing of a human-readable
// AttestationRulebook with its machine-readable AttestationScheme, as
// registered together in the Catalogue of Attestations (ARF 3.0 / TS11 §4).
type Definition struct {
	Rulebook AttestationRulebook `json:"rulebook"`
	Scheme   AttestationScheme   `json:"scheme"`
	// Documents are the published schema documents of this version, byte for
	// byte: their hashes are in the catalogue and in the credentials.
	Documents map[CredentialFormat][]byte `json:"-"`
}
