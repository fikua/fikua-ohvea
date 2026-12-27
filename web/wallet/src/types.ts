import type { JWK } from 'jose';
import type { DisclosurePolicy } from './disclosure';
import type { HolderKey } from './provider';
import type { Transaction } from './history';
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
    batch_credential_issuance?: { batch_size: number };
    /** The registration certificate of the issuer (ETSI TS 119 472-3 §4.2.3). */
    issuer_info?: InfoElement[];
    /** How long the wallet provider has to keep the status of the wallet (EC TS3). */
    preferred_client_status_period?: number;
    /** Of Ohvea: where the wallet revokes what it got, with its refresh token. */
    credential_revocation_endpoint?: string;
    display?: IssuerDisplay[];
    // OID4VCI 1.0 §11.2.2: present when the Authorization Server issuing
    // access tokens for this Credential Issuer is a different entity
    // (fikua-lab-idp) than the Credential Issuer itself
    // (fikua-lab-issuer) — the common case since the AS/Issuer split.
    // Absent means the issuer is its own AS.
    authorization_servers?: string[];
}

/** An element of issuer_info or verifier_info. */
export interface InfoElement { format: string; data: unknown }

interface ProofType {
    proof_signing_alg_values_supported?: string[];
    key_attestations_required?: { preferred_key_storage_status_period?: number };
}

/** How many times a credential can be shown (ETSI TS 119 472-3 §4.2.4). */
export interface ReusePolicy {
    id: string;
    options: { details: string[]; batch_size?: number; reissue_trigger_unused?: number; reissue_trigger_lifetime_left?: number }[];
}

export interface CredentialConfiguration {
    format: string;
    scope?: string;
    vct?: string; // dc+sd-jwt
    doctype?: string; // mso_mdoc
    credential_metadata?: {
        display?: Array<{ name: string; description?: string }>;
        credential_reuse_policy?: ReusePolicy;
        embedded_disclosure_policy?: DisclosurePolicy;
    };
    proof_types_supported?: { jwt?: ProofType; attestation?: ProofType };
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
    refresh_token?: string;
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

/** One of the copies of a credential: the same data, with its own key. */
export interface Copy { raw: string; key: HolderKey }

export interface StoredCredential {
    id: string;
    /** The copy to show next. */
    rawSdJwt: string;
    holderKey: HolderKey;
    /** The copies that nobody saw, besides that one. */
    spare?: Copy[];
    /** Somebody saw rawSdJwt already, and there was no other copy. */
    seen?: boolean;
    format: string;
    issuer: string;
    issuerName: string;
    /** The issuer in the register, for the activity and to move to another wallet. */
    provider?: Provider;
    credentialConfigId: string;
    /** The name that the issuer gives to this type of credential. */
    name?: string;
    vct: string;
    claims: Record<string, unknown>;
    metadata: CredentialMetadata;
    issuedAt: number;
    /** The status list said that the issuer revoked it. */
    revoked?: true;
    reusePolicy?: ReusePolicy;
    disclosurePolicy?: DisclosurePolicy;
    /** How to ask for more copies: the id of a Grant. */
    grantId?: string;
}

/** The issuer of a credential, as the register names it. */
export interface Provider { identifier: string; type: string; name: string }

/** What the issuer gave to renew credentials, and the keys that it is bound to. */
export interface Grant {
    id: string;
    instanceKey: CryptoKeyPair;
    dpopKey: CryptoKeyPair;
    refreshToken?: string;
    issuerUrl?: string;
    authServerUrl?: string;
    clientId?: string;
    /** When it was last tried, in ms. */
    triedAt?: number;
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
    type: 'issued' | 'presented' | 'refused' | 'deleted' | 'failed' | 'request';
    timestamp: number;
    details: string | null;
    /** The whole operation, as EC TS10 describes it: what the person can export. */
    transaction?: Transaction;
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
    /** The Grant with the keys of this issuance. They never leave the browser's key store. */
    grantId?: string;
    /** The attestation of the wallet for this issuance. */
    wia?: string;
    provider?: Provider;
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
    /** The registration certificate of the verifier (ETSI TS 119 472-2 v1.3.1). */
    verifier_info?: InfoElement[];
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
