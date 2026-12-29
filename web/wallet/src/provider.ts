// The wallet provider: the account of this wallet unit, its attestations, and
// the keys of its credentials, which never leave the provider (services/
// wallet-provider). The person confirms each use of a key with the passkey.
import { version } from '../package.json';
import { IDLE_MS, SESSION_KEY, UNIT_KEY, WALLET_PROVIDER_BASE } from './constants';
import { sha256 } from './crypto';
import type { Msg } from './i18n';
import { base64urlDecode, base64urlEncode } from './utils';

/** The provider refused: code is the one of its API. */
export class ProviderError extends Error {
    constructor(readonly code: string, message: Msg, readonly reason?: string) {
        super(message);
        this.name = 'ProviderError';
    }
}

const MESSAGES: Record<string, Msg> = {
    login_required: 'Confirm that it is you to continue.',
    account_unknown: 'This wallet is not active. Activate it with a new passkey.',
    passkey_not_valid: 'The passkey is not correct.',
    wallet_revoked: 'This wallet is revoked.',
    wallet_version_refused: 'This version of the wallet can no longer be used. Close it and open it again to update it.',
    key_unknown: 'The key of this credential no longer exists. Ask for the credential again.',
    code_not_valid: 'The code is not correct.',
    another_wallet: 'This passkey is of another wallet. Use the passkey of this one.',
    too_many_keys: 'This wallet has no room for more credentials. Delete one that you do not use, and try again.',
    too_many_keys_today: 'New wallets can have only a few credentials on their first day. Try again tomorrow.',
    too_many_keys_network: 'The network where you activated this wallet has too many credentials, of all its wallets together. Delete those that you do not use, or write to hola@fikua.com.',
    no_room: 'The wallet provider has no room for more credentials. Write to hola@fikua.com.',
    too_many_wallets: 'Too many wallets were activated from this network today. Try again tomorrow.',
};

// --- Session ---

interface Session { token: string; last: number }
interface Account { session: string; unit_id: string }

function session(): Session | null {
    try {
        const s = JSON.parse(sessionStorage.getItem(SESSION_KEY) ?? 'null') as Session | null;
        return s?.token && Date.now() - s.last < IDLE_MS ? s : null;
    } catch {
        return null;
    }
}

export const hasSession = (): boolean => session() !== null;

/** The person is using the wallet: the time without use starts again. */
export function touchSession(): void {
    const s = session();
    if (s) sessionStorage.setItem(SESSION_KEY, JSON.stringify({ ...s, last: Date.now() }));
}

/** An identifier of the provider: base64url, as it makes them. */
const isIdentifier = (v: unknown): v is string => typeof v === 'string' && /^[\w-]{1,128}$/.test(v);

function startSession({ session: token, unit_id }: Account): void {
    if (!isIdentifier(token) || !isIdentifier(unit_id)) {
        throw new ProviderError('unavailable', 'The wallet provider does not answer. Check the connection and try again.');
    }
    localStorage.setItem(UNIT_KEY, unit_id);
    sessionStorage.setItem(SESSION_KEY, JSON.stringify({ token, last: Date.now() }));
}

/** Locks the wallet. The provider forgets the session too. */
export function endSession(): void {
    const token = session()?.token;
    sessionStorage.removeItem(SESSION_KEY);
    if (token) void post('logout', {}, token).catch(() => {});
}

// --- Calls ---

async function post<T>(path: string, body: unknown, token?: string): Promise<T> {
    let res: Response;
    try {
        res = await fetch(WALLET_PROVIDER_BASE + '/' + path, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}) },
            body: JSON.stringify(body),
        });
    } catch {
        throw new ProviderError('unavailable', 'The wallet provider does not answer. Check the connection and try again.');
    }
    if (res.ok) return await res.json() as T;
    const { error = '', reason } = await res.json().catch(() => ({})) as { error?: string; reason?: string };
    throw new ProviderError(error, MESSAGES[error] ?? 'The wallet provider does not answer. Check the connection and try again.', reason);
}

/** A call of the account. When the session is over, the person confirms and it goes again. */
async function call<T>(path: string, body: unknown): Promise<T> {
    const s = session();
    if (s) {
        try {
            const answer = await post<T>(path, body, s.token);
            touchSession();
            return answer;
        } catch (e) {
            if (!(e instanceof ProviderError && e.code === 'login_required')) throw e;
        }
    }
    await login();
    return post<T>(path, body, session()!.token);
}

// --- Passkey ---

type Json = Record<string, unknown>;
interface Ceremony { id: string; options: { publicKey: Json } }

const bytes = (v: unknown) => base64urlDecode(v as string) as Uint8Array<ArrayBuffer>;
const text = (v: ArrayBuffer | null) => v ? base64urlEncode(new Uint8Array(v)) : undefined;
const withIds = (list: unknown) => (list as Json[] | undefined)?.map(c => ({ ...c, id: bytes(c.id) }));

/** Runs navigator.credentials with the options of the provider, and gives its answer as JSON. */
async function passkey({ options: { publicKey } }: Ceremony): Promise<Json> {
    if (!window.PublicKeyCredential) throw new ProviderError('no_passkey', 'This browser has no passkeys. The wallet needs one.');
    const isNew = 'rp' in publicKey;
    const converted = {
        ...publicKey, challenge: bytes(publicKey.challenge),
        ...(isNew ? {
            user: { ...publicKey.user as Json, id: bytes((publicKey.user as Json).id) },
            excludeCredentials: withIds(publicKey.excludeCredentials),
        } : { allowCredentials: withIds(publicKey.allowCredentials) }),
    };
    let credential: PublicKeyCredential;
    try {
        credential = await (isNew
            ? navigator.credentials.create({ publicKey: converted as unknown as PublicKeyCredentialCreationOptions })
            : navigator.credentials.get({ publicKey: converted as unknown as PublicKeyCredentialRequestOptions })) as PublicKeyCredential;
    } catch (e) {
        console.warn('Passkey not used:', e);
        throw new ProviderError('cancelled', 'You did not confirm with the passkey. Nothing was done.');
    }
    const response = credential.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
    return {
        id: credential.id, rawId: text(credential.rawId), type: credential.type,
        clientExtensionResults: {},
        response: {
            clientDataJSON: text(response.clientDataJSON),
            ...(isNew ? { attestationObject: text(response.attestationObject) } : {
                authenticatorData: text(response.authenticatorData), signature: text(response.signature),
                userHandle: text(response.userHandle),
            }),
        },
    };
}

// --- Account ---

/** Activates this wallet. The code revokes it without the wallet, and is given only now. */
export async function activate(): Promise<{ revocationCode: string }> {
    const ceremony = await post<Ceremony>('account/begin', {});
    const account = await post<Account & { revocation_code: string }>(
        'account/finish', { id: ceremony.id, credential: await passkey(ceremony) });
    startSession(account);
    return { revocationCode: account.revocation_code };
}

/** Opens a session, only of the wallet of this browser. A revoked one throws wallet_revoked, with the reason. */
export async function login(): Promise<void> {
    const ceremony = await post<Ceremony>('login/begin', {});
    const unit = localStorage.getItem(UNIT_KEY);
    startSession(await post<Account>('login/finish', { id: ceremony.id, credential: await passkey(ceremony), ...(unit ? { unit_id: unit } : {}) }));
}

/** Revokes this wallet for ever, with all its keys. */
export async function revokeWallet(): Promise<void> {
    await call('revoke', { unit_id: localStorage.getItem(UNIT_KEY) });
    sessionStorage.removeItem(SESSION_KEY);
}

/** Revokes the wallet of a lost device. The code is enough: the passkey went with the device. */
export async function revokeWithCode(code: string): Promise<void> {
    await post('revoke', { code });
}

// --- Attestations and keys ---

/** A Wallet Instance Attestation for the key jwk (EC TS3). */
export async function walletAttestation(clientId: string, jwk: JsonWebKey, statusPeriod?: number): Promise<string> {
    return (await call<{ wia: string }>('issue-wia', {
        client_id: clientId, jwk, wallet_version: version, ...(statusPeriod ? { status_period: statusPeriod } : {}),
    })).wia;
}

/** A key that the provider keeps. */
export interface RemoteKey { id: string; jwk: JsonWebKey }

/** New keys and their attestation, which has the nonce of the issuer. */
export async function createKeys(
    count: number, nonce: string, statusPeriod?: number,
): Promise<{ keys: RemoteKey[]; attestation: string }> {
    const { keys, key_attestation } = await call<{ keys: RemoteKey[]; key_attestation: string }>(
        'keys', { count, nonce, ...(statusPeriod ? { status_period: statusPeriod } : {}) });
    return { keys, attestation: key_attestation };
}

/** Destroys keys. One that stays is of no use without its credential, so a failure is not told. */
export async function deleteKeys(keys: HolderKey[]): Promise<void> {
    const ids = keys.filter(isRemote).map(k => k.id);
    if (ids.length === 0 || !hasSession()) return;
    await call('keys/delete', { ids }).catch(e => console.warn('Keys not deleted:', e));
}

// --- Signatures ---

/** The key of a credential: in the provider, or in this browser for one of an earlier version. */
export type HolderKey = RemoteKey | CryptoKeyPair;

const isRemote = (key: HolderKey): key is RemoteKey => 'id' in key;

/**
 * Signs each content (ES256, r and s) with its key. The person confirms once with
 * the passkey. The provider gets only the digests: it does not learn who the
 * signature is for.
 */
export async function signAll(items: { key: HolderKey; data: Uint8Array }[]): Promise<Uint8Array[]> {
    const remote = items.flatMap(({ key, data }) => isRemote(key) ? [{ id: key.id, data }] : []);
    let signatures: string[] = [];
    if (remote.length > 0) {
        const ceremony = await call<Ceremony>('sign/begin', {
            items: await Promise.all(remote.map(async ({ id, data }) => ({ key_id: id, digest: base64urlEncode(await sha256(data)) }))),
        });
        ({ signatures } = await call<{ signatures: string[] }>('sign/finish', { id: ceremony.id, credential: await passkey(ceremony) }));
    }
    return Promise.all(items.map(async ({ key, data }) => isRemote(key) ? base64urlDecode(signatures.shift()!)
        : new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key.privateKey, data as Uint8Array<ArrayBuffer>))));
}

export const publicJwk = async (key: HolderKey): Promise<JsonWebKey> => isRemote(key) ? key.jwk
    : crypto.subtle.exportKey('jwk', key.publicKey);
