import type { JWK } from 'jose';
// =========================================================================
// OID4VCI Protocol Types
// =========================================================================

export interface CredentialOffer {
    credential_issuer: string;
    credential_configuration_ids: string[];
    grants?: {
        'urn:ietf:params:oauth:grant-type:pre-authorized_code'?: PreAuthGrant;
        authorization_code?: AuthCodeGrant;
    };
}

export interface PreAuthGrant {
    'pre-authorized_code': string;
    tx_code?: TxCodeConfig;
}

export interface AuthCodeGrant {
    issuer_state?: string;
}

export interface TxCodeConfig {
    length?: number;
    input_mode?: string;
    description?: string;
}

export interface CredentialIssuerMetadata {
    credential_issuer: string;
    credential_endpoint: string;
    nonce_endpoint?: string;
    notification_endpoint?: string;
    credential_request_encryption?: { jwks?: { keys?: JWK[] }; enc_values_supported?: string[]; encryption_required?: boolean };
    credential_response_encryption?: { alg_values_supported?: string[]; enc_values_supported?: string[]; encryption_required?: boolean };
    credential_configurations_supported: Record<string, CredentialConfiguration>;
    display?: IssuerDisplay[];
    // OID4VCI 1.0 §11.2.2: present when the Authorization Server issuing
    // access tokens for this Credential Issuer is a different entity
    // (fikua-lab-idp) than the Credential Issuer itself
    // (fikua-lab-issuer) — the common case since the AS/Issuer split.
    // Absent means the issuer is its own AS.
    authorization_servers?: string[];
}

export interface CredentialConfiguration {
    format: string;
    scope?: string;
    vct?: string; // dc+sd-jwt
    doctype?: string; // mso_mdoc
    credential_metadata?: {
        display?: Array<{ name: string; description?: string }>;
    };
    claims?: unknown[];
}

export interface IssuerDisplay {
    name: string;
    locale?: string;
}

export interface AuthServerMetadata {
    issuer: string;
    token_endpoint: string;
    authorization_endpoint?: string;
    pushed_authorization_request_endpoint?: string;
    jwks_uri?: string;
    grant_types_supported?: string[];
    code_challenge_methods_supported?: string[];
    dpop_signing_alg_values_supported?: string[];
    require_pushed_authorization_requests?: boolean;
    authorization_response_iss_parameter_supported?: boolean;
}

export interface TokenResponse {
    access_token: string;
    token_type: string;
    expires_in?: number;
    c_nonce?: string;
    c_nonce_expires_in?: number;
}

export interface NonceResponse {
    c_nonce: string;
    c_nonce_expires_in?: number;
}

export interface CredentialResponse {
    credentials: Array<{ credential: string }>;
    notification_id?: string;
    c_nonce?: string;
}

// =========================================================================
// Storage Types
// =========================================================================

export interface StoredCredential {
    id: string;
    rawSdJwt: string;
    format: string;
    issuer: string;
    issuerName: string;
    credentialConfigId: string;
    vct: string;
    claims: Record<string, unknown>;
    metadata: CredentialMetadata;
    holderKey: CryptoKeyPair;
    issuedAt: number;
    /** The status list said that the issuer revoked it. */
    revoked?: true;
}

export interface CredentialMetadata {
    alg: string;
    issuedAt: string | null;
    expiresAt: string | null;
}

export interface ActivityEntry {
    id?: number;
    action: string;
    credentialName: string;
    issuerOrVerifier: string;
    type: 'issued' | 'presented' | 'deleted' | 'failed';
    timestamp: number;
    details: string | null;
}

// =========================================================================
// SD-JWT Types
// =========================================================================

export interface ParsedSdJwt {
    raw: string;
    header: Record<string, unknown>;
    payload: Record<string, unknown>;
    disclosedClaims: Record<string, unknown>;
    allClaims: Record<string, unknown>;
    disclosures: Disclosure[];
    issuer: string;
    subject?: string;
    vct?: string;
    issuedAt?: number;
    expiresAt?: number;
    cnf?: { jwk?: JsonWebKey };
    status?: unknown;
    sdAlg?: string;
}

export interface Disclosure {
    salt: string;
    name: string;
    value: unknown;
    raw: string;
}

// =========================================================================
// mdoc Types
// =========================================================================

export interface ParsedMdoc {
    raw: string;
    docType: string;
    claims: Record<string, unknown>;
    /** The same claims by namespace and element. */
    nameSpaces: Map<string, Map<string, unknown>>;
    /** Certificates of the issuer (DER), leaf first. */
    x5chain: Uint8Array[];
    /** The status structure of the MSO. */
    status?: unknown;
    validFrom: string | null;
    validUntil: string | null;
}

// =========================================================================
// Flow State (persisted in sessionStorage during auth code redirect)
// =========================================================================

export interface AuthFlowState {
    offer: CredentialOffer | null;
    issuerMeta: CredentialIssuerMetadata;
    authMeta: AuthServerMetadata;
    configIds: string[];
    state: string;
    codeVerifier: string;
    isHaip: boolean;
    clientId: string;
    redirectUri: string;
    issuerUrl: string;
    // The authorization server's own identifier — the `aud` a wallet
    // client-attestation PoP JWT must carry for THIS server's own
    // /par and /token endpoints to accept it. Distinct from issuerUrl
    // since fikua-lab-idp/fikua-lab-issuer split into separate services.
    authServerUrl: string;
    dpopKeyPair?: ExportedKeyPair;
    wiaKeyPair?: ExportedKeyPair;
}

export interface ExportedKeyPair {
    privateKey: JsonWebKey;
    publicKey: JsonWebKey;
}

export interface GrantInfo {
    type: 'pre-authorized_code' | 'authorization_code';
    data: PreAuthGrant | AuthCodeGrant;
}

export interface OfferData {
    offer?: CredentialOffer;
    offerUri?: string;
    source: 'by_value' | 'by_reference';
}

export interface TokenRequestOptions {
    dpopProof?: string;
    wiaJwt?: string;
    popJwt?: string;
}

/** How to encrypt a Credential Request, and its response when the issuer can. */
export interface CredentialEncryption {
    key: JWK;
    enc: string;
    responseEnc?: string;
}

export interface CredentialRequestOptions {
    dpopProof?: string;
    encryption?: CredentialEncryption | null;
}

// =========================================================================
// OID4VP Protocol Types
// =========================================================================

export interface Oid4vpAuthorizationRequest {
    response_type: string;
    client_id: string;
    response_mode: string;
    response_uri: string;
    nonce: string;
    state: string;
    dcql_query?: DcqlQuery;
    client_metadata?: Record<string, unknown>;
    // MUST NOT be present with direct_post / direct_post.jwt (OID4VP §5.9.3).
    redirect_uri?: string;
    // Array of base64url-encoded JSON transaction_data objects (OID4VP §5). The
    // wallet must reject the request if any entry's type is unsupported.
    transaction_data?: string[];
}

export interface DcqlQuery {
    credentials: DcqlCredentialQuery[];
    credential_sets?: { options: string[][]; required?: boolean }[];
}

export interface DcqlCredentialQuery {
    id: string;
    format: string;
    // vct_values for dc+sd-jwt; doctype_value for mso_mdoc.
    meta?: { vct_values?: string[]; doctype_value?: string };
    trusted_authorities?: { type: string; values: string[] }[];
    claims?: DcqlClaimQuery[];
    claim_sets?: string[][];
}

export interface DcqlClaimQuery {
    id?: string;
    path: (string | number | null)[];
    values?: (string | number | boolean)[];
}
