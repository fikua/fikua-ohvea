import { PRE_AUTH_GRANT, REFUSE_UNREGISTERED_ISSUERS } from './constants';
import { base64urlDecode, base64urlEncode, base64urlEncodeJson, generateRandomString } from './utils';
import { buildJwt, exportPublicJwk, sha256 } from './crypto';
import type {
    CredentialOffer,
    CredentialIssuerMetadata,
    CredentialConfiguration,
    AuthServerMetadata,
    TokenResponse,
    NonceResponse,
    CredentialResponse,
    GrantInfo,
    OfferData,
    TokenRequestOptions,
    CredentialEncryption,
    CredentialRequestOptions,
    PreAuthGrant,
    Oid4vpAuthorizationRequest,
    StoredCredential,
} from './types';
import type { Msg } from './i18n';
import type { Candidate } from './dcql';
import { prepareMdocDeviceResponse } from './mdocPresentation';
import { signAll, type HolderKey } from './provider';
import { cannotIssue, checkRegistration, type CheckedRegistration } from './registration';
import { checkIssuerAccess, checkVerifier, UntrustedVerifierError, type Party, type Verifier } from './trust';
import { CompactEncrypt, compactDecrypt, exportJWK, generateKeyPair, importJWK, importX509, compactVerify, type JWK } from 'jose';

// =========================================================================
// Credential Offer
// =========================================================================

// The schemes that open a wallet to present: OpenID4VP's own, and the one every
// EUDI Wallet supports (ETSI TS 119 472-2 v1.3.1, OIDFVP-HAIP-REDIRECTS-03).
export function isPresentationRequest(uri: string): boolean {
    return /^(openid4vp|eu-eaap):\/\//i.test(uri);
}

// presentationRequestFromUrl turns the wallet's own URL query into the
// openid4vp:// request it carries, or null when it carries none.
export function presentationRequestFromUrl(params: URLSearchParams): string | null {
    const requestUri = params.get('request_uri');
    if (!requestUri) return null;
    const q = new URLSearchParams({ request_uri: requestUri });
    const clientId = params.get('client_id');
    if (clientId) q.set('client_id', clientId);
    return 'openid4vp://?' + q.toString();
}

export function parseCredentialOfferFromUrl(params: URLSearchParams): OfferData | null {
    const offerJson = params.get('credential_offer');
    const offerUri = params.get('credential_offer_uri');
    if (offerJson) return { offer: JSON.parse(decodeURIComponent(offerJson)), source: 'by_value' };
    if (offerUri) return { offerUri: decodeURIComponent(offerUri), source: 'by_reference' };
    return null;
}

export async function fetchCredentialOffer(uri: string): Promise<CredentialOffer> {
    const res = await fetch(uri);
    if (!res.ok) throw new Error('Failed to fetch credential offer: ' + res.status);
    return res.json();
}

// =========================================================================
// Metadata
// =========================================================================

// wellKnownUrl puts the well-known part between the host and the path of an
// identifier (OID4VCI 1.0 §12.2.2, RFC 8414 §3.1).
export function wellKnownUrl(identifier: string, name: string): string {
    const url = new URL(identifier);
    return url.origin + '/.well-known/' + name + url.pathname.replace(/\/$/, '');
}

/** What the wallet knows of an issuer, before it asks for a credential. */
export interface CheckedIssuer {
    meta: CredentialIssuerMetadata;
    /** Null when it does not say who it is with an access certificate that the wallet trusts. */
    party: Party | null;
    checked: CheckedRegistration | null;
    /** What the wallet could not check: the person has to accept it. */
    warnings: Msg[];
}

/**
 * The metadata of an issuer, and who it is. It refuses the metadata of another
 * issuer than the one asked for (OID4VCI 1.0 §12.2.4). Metadata without a correct
 * signature give a warning (ARF 3.0, ISSU_24, ISSU_34 and RPRC_22a).
 */
export async function fetchIssuer(issuerUrl: string): Promise<CheckedIssuer> {
    const url = wellKnownUrl(issuerUrl, 'openid-credential-issuer');
    const res = await fetch(url, { headers: { Accept: 'application/jwt, application/json;q=0.5' } });
    if (!res.ok) throw new Error('Failed to fetch issuer metadata: ' + res.status);
    const body = (await res.text()).trim();
    const other = () => new Error('The metadata belongs to another issuer' satisfies Msg);
    if (!isCompactJws(body)) {
        const meta = JSON.parse(body) as CredentialIssuerMetadata;
        if (meta.credential_issuer !== issuerUrl) throw other();
        return { meta, party: null, checked: null, warnings: [UNKNOWN_ISSUER] };
    }
    const { payload, x5c } = await verifyWithLeaf<CredentialIssuerMetadata & { sub?: string; exp?: number }>(body, 'openidvci-issuer-metadata+jwt');
    if (payload.credential_issuer !== issuerUrl || payload.sub !== issuerUrl) throw other();
    if (payload.exp !== undefined && payload.exp * 1000 <= Date.now()) throw new Error('The metadata of the issuer has expired' satisfies Msg);
    let party: Party;
    try {
        party = await checkIssuerAccess(x5c, issuerUrl);
    } catch (e) {
        console.warn('Issuer not trusted:', e);
        return { meta: payload, party: null, checked: null, warnings: [UNKNOWN_ISSUER] };
    }
    const checked = await checkRegistration(payload.issuer_info, party);
    return typeof checked === 'string'
        ? { meta: payload, party, checked: null, warnings: [...party.warnings, checked] }
        : { meta: payload, party, checked, warnings: party.warnings };
}

const UNKNOWN_ISSUER: Msg = 'The identity of this issuer could not be verified.';

export const fetchIssuerMetadata = async (issuerUrl: string): Promise<CredentialIssuerMetadata> => (await fetchIssuer(issuerUrl)).meta;

/** The warnings for these credentials. It throws when the wallet refuses issuers that are not well registered. */
export function issuerWarnings({ meta, checked, warnings }: CheckedIssuer, configIds: string[]): Msg[] {
    const types = configIds.map(id => credentialConfig(meta, id)).map(c => (c.format === 'mso_mdoc' ? c.doctype : c.vct) ?? '');
    const problem = checked && cannotIssue(checked.registration, types);
    const all = problem ? [...warnings, problem] : warnings;
    if (REFUSE_UNREGISTERED_ISSUERS && all.length > 0) throw new Error(all[0]);
    return all;
}

export async function fetchAuthServerMetadata(authServerUrl: string): Promise<AuthServerMetadata> {
    const res = await fetch(wellKnownUrl(authServerUrl, 'oauth-authorization-server'));
    if (!res.ok) throw new Error('Failed to fetch auth server metadata: ' + res.status);
    const metadata: AuthServerMetadata = await res.json();
    if (metadata.issuer !== authServerUrl) throw new Error('The metadata belongs to another issuer' satisfies Msg); // RFC 8414 §3.3
    return metadata;
}

// credentialConfig is what the issuer says of the credential to ask for.
export function credentialConfig(issuerMeta: CredentialIssuerMetadata, configId: string): CredentialConfiguration {
    const config = issuerMeta.credential_configurations_supported?.[configId];
    if (!config) throw new Error('The issuer does not have the credential of the offer' satisfies Msg);
    return config;
}

const FORMATS = ['dc+sd-jwt', 'mso_mdoc'];

// supportedConfigs are the credentials of an offer that this wallet can keep:
// it asks for all of them, so for every format (ARF 3.0, ISSU_12a).
export function supportedConfigs(issuerMeta: CredentialIssuerMetadata, configIds: string[]): string[] {
    const supported = [...new Set(configIds)].filter(id => FORMATS.includes(credentialConfig(issuerMeta, id).format));
    if (supported.length === 0) throw new Error('The wallet does not know the format of this credential' satisfies Msg);
    return supported;
}

// scopeOf is what to ask the authorization server for: the scopes of the
// metadata, never the identifiers of the configurations (HAIP 1.0 §4.2).
export function scopeOf(issuerMeta: CredentialIssuerMetadata, configIds: string[]): string {
    const scopes = configIds.map(id => credentialConfig(issuerMeta, id).scope);
    if (scopes.some(s => !s)) throw new Error('The issuer does not say how to ask for this credential' satisfies Msg);
    return [...new Set(scopes)].join(' ');
}

// byScope groups the formats of the same credential: they have one scope.
export function byScope(issuerMeta: CredentialIssuerMetadata, configIds: string[]): string[][] {
    const groups = new Map<string, string[]>();
    for (const id of configIds) {
        const scope = credentialConfig(issuerMeta, id).scope ?? id;
        groups.set(scope, [...groups.get(scope) ?? [], id]);
    }
    return [...groups.values()];
}

// checkCredentialType refuses a credential of another type than the one asked
// for (ARF 3.0, ISSU_06 and ISSU_11b). type is the vct, or the docType.
export function checkCredentialType(config: CredentialConfiguration, type: string | null | undefined): void {
    const expected = config.format === 'mso_mdoc' ? config.doctype : config.vct;
    if (!expected || type !== expected) throw new Error('The issuer sent a credential of another type' satisfies Msg);
}

// authorizationCode reads the answer of the authorization server: it must be to
// this request (state) and from the server that was asked (iss, RFC 9207), also
// when it is an error. It returns the code, or throws what happened.
export function authorizationCode(
    params: URLSearchParams, flow: { state: string; authMeta: AuthServerMetadata },
): string {
    if (params.get('state') !== flow.state) throw new Error('Authorization state mismatch' satisfies Msg);
    const iss = params.get('iss');
    const mustHaveIss = flow.authMeta.authorization_response_iss_parameter_supported;
    if ((iss !== null || mustHaveIss) && iss !== flow.authMeta.issuer) {
        throw new Error('The answer comes from another server' satisfies Msg);
    }
    if (params.get('error') === 'access_denied') throw new Error('The issuance was cancelled' satisfies Msg);
    const code = params.get('code');
    if (params.has('error') || !code) throw new Error('The issuer could not authorize the issuance' satisfies Msg);
    return code;
}

// OID4VCI 1.0 §11.2.2: a Credential Issuer's metadata MAY name a
// different Authorization Server via authorization_servers[0]. Since
// the fikua-lab-idp/fikua-lab-issuer split, this is the normal case, not
// an edge case — fetchAuthServerMetadata must be called with the
// resolved AS origin, never assumed to be the issuer's own host.
export function resolveAuthServerUrl(issuerMeta: CredentialIssuerMetadata, issuerUrl: string): string {
    return issuerMeta.authorization_servers?.[0] ?? issuerUrl;
}

// =========================================================================
// Grant Analysis
// =========================================================================

export function analyzeGrant(offer: CredentialOffer): GrantInfo {
    const grants = offer.grants ?? {};
    const preAuth = grants[PRE_AUTH_GRANT];
    if (preAuth) return { type: 'pre-authorized_code', data: preAuth };
    if (grants.authorization_code) return { type: 'authorization_code', data: grants.authorization_code };
    throw new Error('No supported grant type in credential offer');
}

// =========================================================================
// Token Request
// =========================================================================

function authHeaders(options?: TokenRequestOptions): Record<string, string> {
    return {
        'Content-Type': 'application/x-www-form-urlencoded',
        ...(options?.dpopProof ? { DPoP: options.dpopProof } : {}),
        ...(options?.wiaJwt ? { 'OAuth-Client-Attestation': options.wiaJwt } : {}),
        ...(options?.popJwt ? { 'OAuth-Client-Attestation-PoP': options.popJwt } : {}),
    };
}

export async function requestToken(
    tokenEndpoint: string,
    params: Record<string, string>,
    options?: TokenRequestOptions,
): Promise<TokenResponse> {
    const res = await fetch(tokenEndpoint, {
        method: 'POST',
        headers: authHeaders(options),
        body: new URLSearchParams(params).toString(),
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({} as Record<string, string>));
        throw new Error('Token request failed: ' + (err.error_description || err.error || res.status));
    }
    return res.json();
}

// =========================================================================
// Nonce
// =========================================================================

export async function requestNonce(
    nonceEndpoint: string,
    options?: { dpopProof?: string },
): Promise<NonceResponse> {
    const headers: Record<string, string> = {};
    if (options?.dpopProof) headers['DPoP'] = options.dpopProof;
    const res = await fetch(nonceEndpoint, { method: 'POST', headers });
    if (!res.ok) throw new Error('Nonce request failed: ' + res.status);
    return res.json();
}

// =========================================================================
// Proof JWT
// =========================================================================

/** A proof for each key, all signed with one confirmation of the person. */
export async function buildProofJwts(
    keys: { key: HolderKey; jwk: JsonWebKey }[], clientId: string, audience: string, nonce: string, keyAttestation?: string,
): Promise<string[]> {
    const payload = { iss: clientId, aud: audience, iat: Math.floor(Date.now() / 1000), nonce };
    const inputs = keys.map(({ jwk: { kty, crv, x, y } }) => signingInput({
        typ: 'openid4vci-proof+jwt', alg: 'ES256', jwk: { kty, crv, x, y }, ...(keyAttestation ? { key_attestation: keyAttestation } : {}),
    }, payload));
    const signatures = await signAll(inputs.map((input, i) => ({ key: keys[i].key, data: utf8(input) })));
    return inputs.map((input, i) => input + '.' + base64urlEncode(signatures[i]));
}

const utf8 = (text: string) => new TextEncoder().encode(text);
const signingInput = (header: unknown, payload: unknown) => base64urlEncodeJson(header) + '.' + base64urlEncodeJson(payload);

// =========================================================================
// Credential Request
// =========================================================================

/**
 * The encryption for this issuer (OpenID4VCI 1.0 §10): always when both can.
 * The answer is only encrypted when the request is, because otherwise somebody
 * could change the key (§8.2). Null when the issuer does not offer it.
 */
export function credentialEncryption(issuerMeta: CredentialIssuerMetadata): CredentialEncryption | null {
    const { credential_request_encryption: request, credential_response_encryption: response } = issuerMeta;
    const best = (admitted?: string[]) => ENCRYPTIONS.find(e => Array.isArray(admitted) && admitted.includes(e));
    const key = encryptionKey(request?.jwks?.keys);
    const enc = best(request?.enc_values_supported);
    const responseEnc = response?.alg_values_supported?.includes('ECDH-ES') ? best(response.enc_values_supported) : undefined;
    const usable = key?.kid && enc ? { key, enc, ...(responseEnc ? { responseEnc } : {}) } : null;
    if ((request?.encryption_required && !usable) || (response?.encryption_required && !usable?.responseEnc)) {
        throw new Error('The issuer asks for an encryption that the wallet does not have' satisfies Msg);
    }
    return usable;
}

async function encryptJson(content: unknown, key: JWK, enc: string): Promise<string> {
    return new CompactEncrypt(Uint8Array.from(new TextEncoder().encode(JSON.stringify(content))))
        .setProtectedHeader({ alg: 'ECDH-ES', enc, ...(key.kid ? { kid: key.kid } : {}) })
        .encrypt(await importJWK(key, 'ECDH-ES'));
}

export async function requestCredential(
    credentialEndpoint: string,
    accessToken: string,
    tokenType: string,
    credentialConfigId: string,
    proofs: { jwt: string[] } | { attestation: string[] },
    options?: CredentialRequestOptions,
): Promise<CredentialResponse> {
    const encryption = options?.encryption;
    const headers: Record<string, string> = { 'Content-Type': encryption ? 'application/jwt' : 'application/json' };
    const scheme = tokenType === 'DPoP' ? 'DPoP' : 'Bearer';
    headers['Authorization'] = scheme + ' ' + accessToken;
    if (options?.dpopProof) headers['DPoP'] = options.dpopProof;

    const body: Record<string, unknown> = {
        credential_configuration_id: credentialConfigId,
        proofs,
    };
    // A new key for each answer.
    const answerKeys = encryption?.responseEnc ? await generateKeyPair('ECDH-ES', { crv: 'P-256' }) : null;
    if (answerKeys) {
        const jwk = { ...await exportJWK(answerKeys.publicKey), alg: 'ECDH-ES', use: 'enc' };
        body.credential_response_encryption = { jwk, enc: encryption!.responseEnc };
    }
    const res = await fetch(credentialEndpoint, {
        method: 'POST',
        headers,
        body: encryption ? await encryptJson(body, encryption.key, encryption.enc) : JSON.stringify(body),
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({} as Record<string, string>));
        throw new Error('Credential request failed: ' + (err.error_description || err.error || res.status));
    }
    if (!answerKeys) return res.json();
    // An answer in the clear when the wallet asked for encryption does not
    // decrypt, so it is refused (§10).
    const { plaintext } = await compactDecrypt(await res.text(), answerKeys.privateKey, {
        keyManagementAlgorithms: ['ECDH-ES'], contentEncryptionAlgorithms: [encryption!.responseEnc!],
    }).catch(() => { throw new Error('The answer of the issuer is not well encrypted' satisfies Msg); });
    return JSON.parse(new TextDecoder().decode(plaintext)) as CredentialResponse;
}

// =========================================================================
// Notification
// =========================================================================

/**
 * Tell the issuer how the issuance ended (OpenID4VCI 1.0 §11): the credential
 * is stored (credential_accepted), or the person refused it
 * (credential_deleted). Only during the issuance: the issuer never learns that
 * the person deletes a stored credential (ARF 3.0, PAD_03).
 */
export async function notifyIssuer(
    event: 'credential_accepted' | 'credential_deleted' | 'credential_failure',
    issuerMeta: Pick<CredentialIssuerMetadata, 'notification_endpoint'>,
    token: { access_token: string; token_type: string },
    notificationId?: string,
): Promise<void> {
    if (!notificationId || !issuerMeta.notification_endpoint) return;
    try {
        const scheme = token.token_type === 'DPoP' ? 'DPoP' : 'Bearer';
        await fetch(issuerMeta.notification_endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Authorization: scheme + ' ' + token.access_token },
            body: JSON.stringify({ notification_id: notificationId, event }),
        });
    } catch (e) {
        console.warn('Notification failed:', e);
    }
}

/** The person revokes what a refresh token gave (ARF 3.0, VCR_07a). */
export async function revokeCredentials(endpoint: string, refreshToken: string, auth: TokenRequestOptions): Promise<void> {
    const res = await fetch(endpoint, {
        method: 'POST', headers: authHeaders(auth), body: new URLSearchParams({ refresh_token: refreshToken }).toString(),
    });
    if (!res.ok) throw new Error('The issuer could not revoke the credential. Try again later.' satisfies Msg);
}

// =========================================================================
// DPoP
// =========================================================================

export async function buildDpopProof(
    keyPair: CryptoKeyPair,
    method: string,
    uri: string,
    accessToken?: string,
    nonce?: string,
): Promise<string> {
    const pubJwk = await exportPublicJwk(keyPair);
    const header = { typ: 'dpop+jwt', alg: 'ES256', jwk: pubJwk };
    const payload: Record<string, unknown> = {
        htm: method,
        htu: uri,
        iat: Math.floor(Date.now() / 1000),
        jti: generateRandomString(16),
    };
    if (accessToken) payload.ath = base64urlEncode(await sha256(accessToken));
    if (nonce) payload.nonce = nonce;
    return buildJwt(header, payload, keyPair.privateKey);
}

// =========================================================================
// The wallet towards the authorization server
// =========================================================================

export async function generateWiaPop(
    wiaKeyPair: CryptoKeyPair,
    clientId: string,
    audience: string,
): Promise<string> {
    const pubJwk = await exportPublicJwk(wiaKeyPair);
    const header = { typ: 'oauth-client-attestation-pop+jwt', alg: 'ES256', jwk: pubJwk };
    const payload = {
        iss: clientId,
        aud: audience,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 300,
        jti: generateRandomString(16),
    };
    return buildJwt(header, payload, wiaKeyPair.privateKey);
}

// =========================================================================
// PAR (Pushed Authorization Request)
// =========================================================================

export async function pushAuthorizationRequest(
    parEndpoint: string,
    params: Record<string, string>,
    options?: TokenRequestOptions,
): Promise<{ request_uri: string; expires_in: number }> {
    const res = await fetch(parEndpoint, {
        method: 'POST',
        headers: authHeaders(options),
        body: new URLSearchParams(params).toString(),
    });
    if (!res.ok) {
        const err = await res.json().catch(() => ({} as Record<string, string>));
        throw new Error('PAR failed: ' + (err.error_description || err.error || res.status));
    }
    return res.json();
}

// =========================================================================
// Pre-auth grant data helper
// =========================================================================

export function getPreAuthCode(grant: GrantInfo): string {
    return (grant.data as PreAuthGrant)['pre-authorized_code'];
}

export function getPreAuthTxCode(grant: GrantInfo): PreAuthGrant['tx_code'] | undefined {
    return (grant.data as PreAuthGrant).tx_code;
}

// =========================================================================
// OID4VP — Presentation
// =========================================================================

/** A presentation request, and the trusted relying party that signed it. */
export interface VerifiedRequest {
    authReq: Oid4vpAuthorizationRequest;
    verifier: Verifier;
}

/**
 * Fetch the Authorization Request (Request Object) from the verifier.
 *
 * Only a signed JAR is accepted (HAIP §5.1): a compact JWS with
 * typ=oauth-authz-req+jwt, signed with the access certificate in its x5c
 * header. Throws UntrustedVerifierError when the relying party cannot be
 * authenticated.
 */
const NOT_ENCRYPTED = 'Rejected: the verifier does not ask for an encrypted answer';

export async function fetchRequestObject(requestUri: string): Promise<VerifiedRequest> {
    const res = await fetch(requestUri, {
        headers: { 'Accept': 'application/oauth-authz-req+jwt' },
    });
    if (!res.ok) throw new Error('Failed to fetch request object: ' + res.status);

    const verified = await verifySignedRequestObject((await res.text()).trim());
    const { authReq } = verified;
    if (authReq.response_type !== 'vp_token') {
        throw new Error('Unsupported response_type: ' + authReq.response_type);
    }
    // state is optional in OID4VP 1.0 Final; only response_uri and nonce are required.
    if (!authReq.response_uri || !authReq.nonce) {
        throw new Error('Missing required fields in authorization request');
    }
    // HAIP 1.0 §5: the answer has personal data, so it always goes encrypted.
    // Checked here, before the person is asked.
    if (authReq.response_mode !== 'direct_post.jwt' || !responseEncryption(authReq)) {
        throw new Error(NOT_ENCRYPTED);
    }
    return verified;
}

/** True for a compact JWS (three base64url segments separated by dots). */
function isCompactJws(s: string): boolean {
    const parts = s.split('.');
    return parts.length === 3 && parts.every(p => /^[A-Za-z0-9_-]+$/.test(p));
}

/**
 * Verify a signed request object (JAR): its signature with the leaf of x5c,
 * and that leaf with the trusted list.
 */
async function verifySignedRequestObject(jws: string): Promise<VerifiedRequest> {
    if (!isCompactJws(jws)) throw new UntrustedVerifierError('The request is not signed');
    const { payload, x5c } = await verifyWithLeaf<Oid4vpAuthorizationRequest>(jws, 'oauth-authz-req+jwt').catch(() => {
        throw new UntrustedVerifierError('The request is not signed with an access certificate');
    });
    return { authReq: payload, verifier: await checkVerifier(x5c, payload.client_id) };
}

/** The payload of a JWS, signed with the first certificate that it brings. Who that is, is not checked here. */
async function verifyWithLeaf<T>(jws: string, typ: string): Promise<{ payload: T; x5c: string[] }> {
    const { x5c = [] } = JSON.parse(new TextDecoder().decode(base64urlDecode(jws.split('.')[0]))) as { x5c?: string[] };
    // jose's importX509 expects a PEM; wrap the base64 DER from x5c[0] (leaf).
    const { payload, protectedHeader } = await compactVerify(jws, await importX509(derToPem(x5c[0]), 'ES256'), { algorithms: ['ES256'] });
    if (protectedHeader.typ !== typ) throw new Error('wrong typ');
    return { payload: JSON.parse(new TextDecoder().decode(payload)) as T, x5c };
}

/** Wrap a base64 DER certificate (x5c entry) as a PEM string. */
function derToPem(b64der: string): string {
    const lines = b64der.match(/.{1,64}/g)?.join('\n') ?? b64der;
    return `-----BEGIN CERTIFICATE-----\n${lines}\n-----END CERTIFICATE-----`;
}

/** A presentation that waits for the signature of its key. */
export interface Unsigned {
    data: Uint8Array;
    finish(signature: Uint8Array): string;
}

/**
 * The presentation of an SD-JWT VC: <issuer-jwt>~<disc1>~<disc2>~...~<kb-jwt>.
 * With no disclosures it is "<issuer-jwt>~<kb-jwt>".
 */
export async function prepareVpToken(
    credential: Pick<StoredCredential, 'rawSdJwt'>, disclosures: string[], nonce: string, audience: string,
): Promise<Unsigned> {
    const sdJwtWithoutKb = credential.rawSdJwt.split('~')[0] + '~' + disclosures.map(d => d + '~').join('');
    const input = signingInput({ typ: 'kb+jwt', alg: 'ES256' }, {
        iat: Math.floor(Date.now() / 1000), aud: audience, nonce, sd_hash: base64urlEncode(await sha256(sdJwtWithoutKb)),
    });
    return { data: utf8(input), finish: signature => sdJwtWithoutKb + input + '.' + base64urlEncode(signature) };
}

/**
 * The vp_token of the credentials that the person chose, by query id. An mdoc
 * is signed over the key that encrypts the answer: the verifier checks it. The
 * person confirms once for all of them.
 */
export async function buildAnswer(
    authReq: Oid4vpAuthorizationRequest, chosen: Map<string, Candidate>,
): Promise<Record<string, string[]>> {
    const all = await Promise.all([...chosen].map(async ([id, { credential, disclosures, elements }]) => ({
        id, key: credential.holderKey, unsigned: credential.format === 'mso_mdoc'
            ? await prepareMdocDeviceResponse({
                rawMdoc: credential.rawSdJwt, // raw IssuerSigned bytes (field is misnamed)
                docType: credential.vct,
                requestedElements: elements,
                clientId: authReq.client_id,
                nonce: authReq.nonce,
                responseUri: authReq.response_uri,
                encryptionJwk: responseEncryption(authReq)?.key as { crv: string; kty: string; x: string; y: string },
            })
            : await prepareVpToken(credential, disclosures, authReq.nonce, authReq.client_id),
    })));
    const signatures = await signAll(all.map(({ key, unsigned }) => ({ key, data: unsigned.data })));
    return Object.fromEntries(all.map(({ id, unsigned }, i) => [id, [unsigned.finish(signatures[i])]]));
}

/** Encryption that the wallet can use, the best one first (HAIP 1.0 §5; ETSI TS 119 472-3, CRYPTO-5-01). */
const ENCRYPTIONS = ['A256GCM', 'A128GCM'];

/** The first key that the wallet can encrypt to: P-256, and not only for signatures. */
const encryptionKey = (keys?: JWK[]): JWK | undefined => (Array.isArray(keys) ? keys : [])
    .find(k => k.kty === 'EC' && k.crv === 'P-256' && k.use !== 'sig' && (k.alg ?? 'ECDH-ES') === 'ECDH-ES');

/**
 * How to encrypt the answer: the first P-256 key of client_metadata.jwks that
 * is not only for signatures, and the best encryption that the verifier admits.
 * Without encrypted_response_enc_values_supported it is A128GCM (OpenID4VP 1.0
 * §5.1). Null when the verifier gives nothing that the wallet can use.
 */
export function responseEncryption(authReq: Oid4vpAuthorizationRequest): { key: JWK; enc: string } | null {
    const metadata = authReq.client_metadata ?? {};
    const key = encryptionKey((metadata.jwks as { keys?: JWK[] } | undefined)?.keys);
    const admitted = metadata.encrypted_response_enc_values_supported ?? ['A128GCM'];
    const enc = Array.isArray(admitted) ? ENCRYPTIONS.find(e => admitted.includes(e)) : undefined;
    return key && enc ? { key, enc } : null;
}

/** Submit the VP Token, always encrypted, to the verifier's response_uri. */
export async function submitPresentation(
    authReq: Oid4vpAuthorizationRequest,
    vpToken: Record<string, string[]>,
): Promise<Response> {
    const encryption = responseEncryption(authReq);
    if (!encryption) throw new Error(NOT_ENCRYPTED);
    const { key, enc } = encryption;

    // vp_token is a DCQL-keyed JSON object (OID4VP 1.0 Final §8.1). state is
    // optional: only included when the request has it.
    const answer: Record<string, unknown> = { vp_token: vpToken };
    if (authReq.state) answer.state = authReq.state;
    const jwe = await encryptJson(answer, key, enc);

    return fetch(authReq.response_uri, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ response: jwe }).toString(),
    });
}
