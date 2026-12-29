// Getting credentials from an issuer: several copies of each one, each with a
// key of its own that is shown once (ARF 3.0, topic 10), and more copies later
// without the person (reissue). Nothing here touches the page.
import { ACCEPT_UNLISTED_ISSUERS } from './constants';
import { generateKeyPair, exportPublicJwk } from './crypto';
import { issuance } from './history';
import type { Msg } from './i18n';
import { parseMdoc } from './mdoc';
import {
    buildDpopProof, buildProofJwts, checkCredentialType, credentialConfig, credentialEncryption, fetchAuthServerMetadata,
    fetchIssuer, generateWiaPop, issuerWarnings, notifyIssuer, requestCredential, requestNonce, requestToken, revokeCredentials,
    type CheckedIssuer,
} from './protocol';
import { createKeys, deleteKeys, walletAttestation, type RemoteKey } from './provider';
import { checkReceived } from './received';
import { parseSdJwt, sdJwtClaims } from './sdjwt';
import { getAllCredentials, getCredential, getGrant, logActivity, saveCredential, saveGrant } from './storage';
import { knownStatus } from './status';
import { findIssuer, NotListedError, REVOCATION_UNKNOWN, UnknownListError } from './trust';
import type {
    Copy, CredentialConfiguration, CredentialIssuerMetadata, Grant, Provider, ReusePolicy, StoredCredential, TokenRequestOptions, TokenResponse,
} from './types';

/** More copies than this take long to ask for, and the person rarely needs them. */
const MAX_COPIES = 10;
/** A silent renewal that failed is not tried again before this time. */
const RETRY_MS = 60 * 60 * 1000;

// --- The wallet towards one issuer ---

/** New keys for one issuance: two issuers cannot see that they talk to the same wallet (ISSU_35a). */
export async function newGrant(): Promise<Grant> {
    const grant = { id: crypto.randomUUID(), instanceKey: await generateKeyPair(), dpopKey: await generateKeyPair() };
    await saveGrant(grant);
    return grant;
}

export const attestationFor = async (grant: Grant, clientId: string, meta: CredentialIssuerMetadata): Promise<string> =>
    walletAttestation(clientId, await exportPublicJwk(grant.instanceKey), meta.preferred_client_status_period);

/** What the wallet proves in each request to the authorization server (HAIP §4). */
export async function clientAuth(
    grant: Grant, wia: string, clientId: string, authServerUrl: string, endpoint: string,
): Promise<Required<TokenRequestOptions>> {
    return {
        wiaJwt: wia, popJwt: await generateWiaPop(grant.instanceKey, clientId, authServerUrl),
        dpopProof: await buildDpopProof(grant.dpopKey, 'POST', endpoint),
    };
}

// --- Receiving ---

/** An issuance with its token. */
export interface Issuance {
    meta: CredentialIssuerMetadata;
    issuerUrl: string;
    clientId: string;
    token: TokenResponse;
    /** Null when the token is not bound to a key. */
    dpopKey: CryptoKeyPair | null;
    grantId?: string;
    provider?: Provider;
}

/** A credential that passed every check and waits for the person's answer. */
export interface Received {
    credential: StoredCredential;
    configId: string;
    notificationId?: string;
    warnings: Msg[];
}

const policyOption = (policy: ReusePolicy | undefined) =>
    policy?.options.find(o => o.details.includes('once_only')) ?? policy?.options[0];

/** How many copies to ask for: what the issuer wants, up to what it accepts. */
export function copiesToAskFor(meta: CredentialIssuerMetadata, config: CredentialConfiguration): number {
    const max = meta.batch_credential_issuance?.batch_size ?? 1;
    const wanted = policyOption(config.credential_metadata?.credential_reuse_policy)?.batch_size ?? max;
    return Math.max(1, Math.min(max, wanted, MAX_COPIES));
}

export async function receiveCredential(from: Issuance, configId: string, step: (text: Msg) => void = () => {}): Promise<Received> {
    const { meta, issuerUrl, clientId, token, dpopKey } = from;
    const config = credentialConfig(meta, configId);
    step('Requesting nonce...');
    const nonce = await requestNonce(meta.nonce_endpoint!,
        dpopKey ? { dpopProof: await buildDpopProof(dpopKey, 'POST', meta.nonce_endpoint!) } : {});

    step('Generating proof...');
    const types = config.proof_types_supported ?? {};
    const asked = (types.attestation ?? types.jwt)?.key_attestations_required;
    const { keys, attestation } = await createKeys(
        copiesToAskFor(meta, config), nonce.c_nonce, asked?.preferred_key_storage_status_period);
    try {
        const proofs = types.attestation ? { attestation: [attestation] } : {
            jwt: await buildProofJwts(keys.map(key => ({ key, jwk: key.jwk })), clientId, issuerUrl, nonce.c_nonce,
                types.jwt?.key_attestations_required ? attestation : undefined),
        };
        step('Requesting credential...');
        const response = await requestCredential(meta.credential_endpoint, token.access_token, token.token_type, configId, proofs, {
            encryption: credentialEncryption(meta),
            ...dpopKey && { dpopProof: await buildDpopProof(dpopKey, 'POST', meta.credential_endpoint, token.access_token) },
        });
        step('Checking the credential...');
        try {
            const { credential, warnings } = await checked(response.credentials.map(c => c.credential), keys, from, configId, config);
            return { credential, warnings, configId, notificationId: response.notification_id };
        } catch (err) {
            await notifyIssuer('credential_failure', meta, token, response.notification_id);
            throw err;
        }
    } catch (err) {
        await deleteKeys(keys);
        throw err;
    }
}

/** Every copy has to be correct, with its own key. One wrong copy refuses them all. */
async function checked(
    raws: string[], keys: RemoteKey[], from: Issuance, configId: string, config: CredentialConfiguration,
): Promise<{ credential: StoredCredential; warnings: Msg[] }> {
    const copies: Copy[] = [];
    const free = [...keys];
    let first: Awaited<ReturnType<typeof contentOf>> | undefined;
    let warnings: Msg[] = [];
    for (const raw of raws) {
        const content = await contentOf(raw, config.format);
        checkCredentialType(config, content.vct);
        const { key, chain } = await checkReceived(raw, config.format, free.map(k => k.jwk));
        if (!first) warnings = await listWarnings(content.vct, chain);
        first ??= content;
        copies.push({ raw, key: free.splice(key, 1)[0] });
    }
    if (!first) throw new Error('The issuer sent no credential' satisfies Msg);
    await deleteKeys(free); // the issuer can give fewer copies
    const [{ raw, key }, ...spare] = copies;
    const { meta, issuerUrl, provider, grantId } = from;
    return {
        warnings,
        credential: {
            id: crypto.randomUUID(), rawSdJwt: raw, holderKey: key, spare, ...first,
            issuer: issuerUrl, issuerName: provider?.name ?? meta.display?.[0]?.name ?? issuerUrl,
            credentialConfigId: configId, name: config.credential_metadata?.display?.[0]?.name, issuedAt: Date.now(),
            ...(provider ? { provider } : {}), ...(grantId ? { grantId } : {}),
            reusePolicy: config.credential_metadata?.credential_reuse_policy,
            disclosurePolicy: config.credential_metadata?.embedded_disclosure_policy,
        },
    };
}

async function contentOf(raw: string, format: string): Promise<Pick<StoredCredential, 'format' | 'vct' | 'claims' | 'metadata'>> {
    if (format === 'mso_mdoc') {
        const mdoc = parseMdoc(raw);
        return {
            format, vct: mdoc.docType, claims: mdoc.claims,
            metadata: { alg: 'ES256', issuedAt: mdoc.validFrom, expiresAt: mdoc.validUntil },
        };
    }
    const sdJwt = parseSdJwt(raw);
    const date = (seconds?: number) => seconds ? new Date(seconds * 1000).toISOString() : null;
    return {
        format: (sdJwt.header.typ as string) || 'dc+sd-jwt', vct: sdJwt.vct ?? '', claims: await sdJwtClaims(raw),
        metadata: { alg: (sdJwt.header.alg as string) || 'ES256', issuedAt: date(sdJwt.issuedAt), expiresAt: date(sdJwt.expiresAt) },
    };
}

/** Refuses a signer that is not in the trusted list of its type (ISSU_07, ISSU_09 and ISSU_10). */
async function listWarnings(type: string, chain: (string | Uint8Array<ArrayBuffer>)[]): Promise<Msg[]> {
    try {
        await findIssuer(type, chain);
        return [];
    } catch (e) {
        console.warn('Signer of the credential not found in a list:', e);
        if (e instanceof UnknownListError || ACCEPT_UNLISTED_ISSUERS) return ['The wallet could not check that this issuer is in a trusted list.'];
        throw new Error((e instanceof NotListedError
            ? 'The issuer of the credential is not in the trusted list. It was not stored.'
            : 'The trusted list of the issuers is not available. The credential was not stored. Try again later.') satisfies Msg);
    }
}

const PROVIDER_TYPES: [string, string][] = [
    ['/PID_Provider', 'PIDProvider'], ['/QEAA_Provider', 'QEAAProvider'], ['/PUB_EAA_Provider', 'PubEAAProvider'],
];

/** The issuer as the register names it. Undefined when the wallet could not check it. */
export function providerOf({ checked: registration }: CheckedIssuer): Provider | undefined {
    if (!registration) return undefined;
    const { sub, name, entitlements = [] } = registration.registration;
    const type = PROVIDER_TYPES.find(([suffix]) => entitlements.some(e => e.endsWith(suffix)))?.[1] ?? 'EAAProvider';
    return { identifier: sub, name, type };
}

// --- Copies ---

/** How many copies nobody has seen. */
export const unusedCopies = (c: StoredCredential): number => (c.spare?.length ?? 0) + (c.seen ? 0 : 1);

/**
 * Somebody saw the copy in use: the next one takes its place, and its key is
 * destroyed. The last one stays, so the person can still use it without
 * connection to the issuer (ISSU_47).
 */
export async function copyWasSeen(id: string): Promise<void> {
    const cred = await getCredential(id);
    if (!cred) return;
    const [next, ...spare] = cred.spare ?? [];
    if (!next) {
        await saveCredential({ ...cred, seen: true });
        return;
    }
    await saveCredential({ ...cred, rawSdJwt: next.raw, holderKey: next.key, spare, seen: false });
    await deleteKeys([cred.holderKey]);
}

/** Whether it is time to ask for more copies, as the issuer said (TS 119 472-3 §4.2.4). */
export function needsRenewal(c: StoredCredential, now = Date.now()): boolean {
    const option = policyOption(c.reusePolicy);
    if (!c.grantId || !option || knownStatus(c, new Date(now)) === 'revoked') return false;
    if (option.reissue_trigger_unused !== undefined && unusedCopies(c) <= option.reissue_trigger_unused) return true;
    const until = c.metadata.expiresAt ? Date.parse(c.metadata.expiresAt) : Infinity;
    return option.reissue_trigger_lifetime_left !== undefined && until - now <= option.reissue_trigger_lifetime_left * 1000;
}

// --- Renewing ---

// They change with each copy, or say nothing of the person.
const TECHNICAL = new Set(['iss', 'sub', 'iat', 'nbf', 'exp', 'vct', 'cnf', 'status', '_sd_alg']);

/** The names of the data that changed (ISSU_59). */
export function changedClaims(before: Record<string, unknown>, after: Record<string, unknown>): string[] {
    return [...new Set([...Object.keys(before), ...Object.keys(after)])]
        .filter(name => !TECHNICAL.has(name) && JSON.stringify(before[name]) !== JSON.stringify(after[name]));
}

/** The issuer of a credential again, and what the wallet proves to it. */
async function withGrant(cred: StoredCredential) {
    const grant = await getGrant(cred.grantId);
    if (!grant?.refreshToken || !grant.issuerUrl || !grant.authServerUrl || !grant.clientId) {
        throw new Error('This credential cannot be renewed. Ask for it again.' satisfies Msg);
    }
    const { refreshToken, issuerUrl, authServerUrl, clientId } = grant;
    const issuer = await fetchIssuer(issuerUrl);
    const wia = await attestationFor(grant, clientId, issuer.meta);
    return { grant, issuer, refreshToken, issuerUrl, clientId, auth: (endpoint: string) => clientAuth(grant, wia, clientId, authServerUrl, endpoint) };
}

/**
 * New copies of a credential, without going to the page of the issuer. accept
 * asks the person about an issuer with warnings; without the person it is a no.
 */
export async function renew(
    cred: StoredCredential, name: string, byPerson: boolean, accept: (warnings: Msg[]) => boolean = () => false,
): Promise<string[]> {
    const log = (reason?: string) => logActivity(reason ? 'The credential was not renewed' : 'Credential renewed', name, cred.issuerName,
        reason ? 'failed' : 'issued', reason, issuance({
            issuer: cred.issuer, provider: cred.provider, types: [cred.vct], asked: 1, issued: reason ? 0 : 1, byPerson, again: true, reason,
        }));
    try {
        const { grant, issuer, refreshToken, issuerUrl, clientId, auth } = await withGrant(cred);
        await saveGrant({ ...grant, triedAt: Date.now() });
        const warnings = issuerWarnings(issuer, [cred.credentialConfigId]);
        if (warnings.length > 0 && !accept(warnings)) throw new Error(warnings[0]);
        const authMeta = await fetchAuthServerMetadata(grant.authServerUrl!);
        const token = await requestToken(authMeta.token_endpoint,
            { grant_type: 'refresh_token', refresh_token: refreshToken, client_id: clientId }, await auth(authMeta.token_endpoint));
        if (token.refresh_token) await saveGrant({ ...grant, refreshToken: token.refresh_token, triedAt: Date.now() });
        const from: Issuance = {
            meta: issuer.meta, issuerUrl, clientId, token, dpopKey: token.token_type === 'DPoP' ? grant.dpopKey : null,
            grantId: grant.id, provider: providerOf(issuer) ?? cred.provider,
        };
        const { credential, notificationId } = await receiveCredential(from, cred.credentialConfigId);
        const now = await getCredential(cred.id);
        if (!now) { // the person deleted it meanwhile
            await deleteKeys([credential.holderKey, ...(credential.spare ?? []).map(c => c.key)]);
            return [];
        }
        await saveCredential({ ...credential, id: cred.id });
        await deleteKeys([now.holderKey, ...(now.spare ?? []).map(c => c.key)]);
        await notifyIssuer('credential_accepted', issuer.meta, token, notificationId);
        await log();
        return changedClaims(cred.claims, credential.claims);
    } catch (e) {
        await log((e as Error).message);
        throw e;
    }
}

/** Renews what needs it. The person sees only data that changed. */
export async function renewAll(nameOf: (c: StoredCredential) => string, changed: (c: StoredCredential, claims: string[]) => void): Promise<void> {
    for (const cred of await getAllCredentials()) {
        if (!needsRenewal(cred) || Date.now() - ((await getGrant(cred.grantId))?.triedAt ?? 0) < RETRY_MS) continue;
        try {
            // The person accepted this issuer before. A list of revoked certificates that
            // cannot be read now is no reason to use the last copy again and again.
            const claims = await renew(cred, nameOf(cred), false, warnings => warnings.every(w => w === REVOCATION_UNKNOWN));
            if (claims.length > 0) changed(cred, claims);
        } catch (e) {
            console.warn('Not renewed:', e);
        }
    }
}

/** The person revokes a credential, with every other one of the same issuance (VCR_07a). */
export async function revokeOwn(cred: StoredCredential): Promise<StoredCredential[]> {
    const { issuer, refreshToken, auth } = await withGrant(cred);
    const endpoint = issuer.meta.credential_revocation_endpoint;
    if (!endpoint) throw new Error('This issuer does not let you revoke the credential from the wallet.' satisfies Msg);
    await revokeCredentials(endpoint, refreshToken, await auth(endpoint));
    const all = (await getAllCredentials()).filter(c => c.grantId === cred.grantId);
    for (const c of all) await saveCredential({ ...c, revoked: true });
    return all;
}
