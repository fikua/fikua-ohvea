package model

// CredentialFormat is the OID4VCI issuance format identifier.
type CredentialFormat string

const (
	FormatSDJWTVC CredentialFormat = "dc+sd-jwt"
	FormatMDoc    CredentialFormat = "mso_mdoc"
)

// AttestationCategory is the ETSI TS 119 472-1 `category` attribute value,
// indicating the legal nature of an attestation. PIDs use their own
// `attestation_legal_category` attribute (ARF Annex 3.01) instead of this one.
type AttestationCategory string

const (
	CategoryQEAA            AttestationCategory = "urn:etsi:esi:eaa:eu:qualified"
	CategoryPubEAA          AttestationCategory = "urn:etsi:esi:eaa:eu:pub"
	CategoryNonQualifiedEAA AttestationCategory = "eaa:eu:non-qualified"
)

// ETSICategoryMdocNamespace is the mdoc namespace mandated by ETSI TS 119
// 472-2 clause 6.2.2.1 for the `category` attribute's ClaimDefinition when
// an EAA supports mso_mdoc. Not used by any bundled definition yet (none
// currently supports mdoc), but is the exact, spec-mandated value any
// future EAA's mdoc FormatSchema.Claims[category].Namespace must use — do
// not invent a different namespace for it.
const ETSICategoryMdocNamespace = "org.etsi.01947201.010101"

// Presence states whether an attribute or claim is required, per the
// Attestation Rulebook template §2.
type ValueType string

// The value types of a claim (ClaimDefinition.ValueType).
const (
	ValueString    ValueType = "string"
	ValueDate      ValueType = "date" // ISO 8601-1 YYYY-MM-DD
	ValueInteger   ValueType = "integer"
	ValueCountry   ValueType = "country"   // ISO 3166-1 alpha-2
	ValueCountries ValueType = "countries" // one or more ISO 3166-1 alpha-2 codes
	ValuePlace     ValueType = "place"     // {country?, region?, locality?}, at least one
	ValueImage     ValueType = "image"     // JPEG (data URL in SD-JWT VC, bstr in mdoc)
)

// ClaimSource says who supplies a claim's value.
type ClaimSource string

// The sources of a claim value (ClaimDefinition.Source).
const (
	SourceSubject ClaimSource = ""
	SourceIssuer  ClaimSource = "issuer"
)

type Presence string

const (
	PresenceMandatory   Presence = "mandatory"
	PresenceOptional    Presence = "optional"
	PresenceConditional Presence = "conditional"
)

// Disclosability is the SD-JWT VC selective disclosure requirement for a
// claim (Rulebook template §3.2, ARB_30). Not applicable to mdoc claims.
type Disclosability string

const (
	DisclosabilityMust    Disclosability = "MUST"
	DisclosabilityMay     Disclosability = "MAY"
	DisclosabilityMustNot Disclosability = "MUST NOT"
)

// BindingType is the ARF 3.0 / TS11 SchemaMeta.bindingType: the cryptographic
// binding required for issuance.
type BindingType string

const (
	BindingClaim     BindingType = "claim"
	BindingKey       BindingType = "key"
	BindingBiometric BindingType = "biometric"
	BindingNone      BindingType = "none"
)

// AssuranceLevel is the ARF 3.0 / TS11 SchemaMeta.attestationLoS, per
// OpenID4VCI Annex D.2.
type AssuranceLevel string

const (
	AssuranceHigh          AssuranceLevel = "iso_18045_high"
	AssuranceModerate      AssuranceLevel = "iso_18045_moderate"
	AssuranceEnhancedBasic AssuranceLevel = "iso_18045_enhanced-basic"
	AssuranceBasic         AssuranceLevel = "iso_18045_basic"
)

// TrustFrameworkType is the applicable trust model for a TrustAuthority.
type TrustFrameworkType string

const (
	FrameworkAKI              TrustFrameworkType = "aki"
	FrameworkETSITL           TrustFrameworkType = "etsi_tl"
	FrameworkOpenIDFederation TrustFrameworkType = "openid_federation"
)
