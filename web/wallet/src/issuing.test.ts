import { beforeEach, describe, expect, it, vi } from 'vitest';
import { changedClaims, copiesToAskFor, copyWasSeen, needsRenewal, renew, renewAll, revokeOwn } from './issuing';
import type { CheckedIssuer } from './protocol';
import { _resetDbForTest, getAllActivity, getCredential, getGrant, saveCredential, saveGrant } from './storage';
import { generateKeyPair } from './crypto';
import { issuer, sdJwt, signedSdJwt, type Issuer } from './test/credentials';
import { deleted, fake } from './test/provider';
import type { CredentialConfiguration, CredentialIssuerMetadata, ReusePolicy, StoredCredential } from './types';

vi.mock('./provider', async original => ({ ...await original<object>(), ...(await import('./test/provider')).fake }));
vi.mock('./trust', async original => ({ ...await original<object>(), findIssuer: async () => 'Provider' }));
let checkedIssuer: CheckedIssuer;
vi.mock('./protocol', async original => ({ ...await original<object>(), fetchIssuer: async () => checkedIssuer }));

const URL_ = 'https://issuer.test';
const policy: ReusePolicy = { id: 'p', options: [{ details: ['once_only'], batch_size: 4, reissue_trigger_unused: 1 }] };
const config = { format: 'dc+sd-jwt', vct: 'urn:pid', proof_types_supported: { attestation: {} }, credential_metadata: { credential_reuse_policy: policy } };
const meta = {
    credential_issuer: URL_, credential_endpoint: URL_ + '/credential', nonce_endpoint: URL_ + '/nonce', credential_revocation_endpoint: URL_ + '/revoke',
    batch_credential_issuance: { batch_size: 20 }, credential_configurations_supported: { pid: config },
} as unknown as CredentialIssuerMetadata;
let by: Issuer;
let name = 'Ada';
let status = 200;
const requests: { path: string; body: string; headers: Record<string, string> }[] = [];

beforeEach(async () => {
    indexedDB = new IDBFactory();
    _resetDbForTest();
    requests.length = 0;
    deleted.length = 0;
    name = 'Ada';
    status = 200;
    by = await issuer();
    checkedIssuer = { meta, party: null, checked: null, warnings: [] };
    vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
        const path = url.replace(URL_, '');
        requests.push({ path, body: String(init.body ?? ''), headers: init.headers as Record<string, string> });
        const answers: Record<string, () => unknown> = {
            '/.well-known/oauth-authorization-server': () => ({ issuer: URL_, token_endpoint: URL_ + '/token' }),
            '/token': () => ({ access_token: 'at', token_type: 'DPoP', refresh_token: 'r2' }),
            '/nonce': () => ({ c_nonce: 'n' }),
            '/credential': async () => {
                const [ka] = JSON.parse(String(init.body)).proofs.attestation as string[];
                const { keys } = JSON.parse(atob(ka.split('.')[1])) as { keys: JsonWebKey[] };
                return { credentials: await Promise.all(keys.map(async jwk => ({ credential: await signedSdJwt(by, await generateKeyPair(), { cnf: { jwk }, name }) }))) };
            },
            '/revoke': () => ({}),
        };
        return new Response(JSON.stringify(await answers[path]()), { status: path === '/token' ? status : 200 });
    });
});

async function held(more: Partial<StoredCredential> = {}): Promise<StoredCredential> {
    const { keys: [key] } = await fake.createKeys(1, 'n');
    await saveGrant({
        id: 'g', instanceKey: await generateKeyPair(), dpopKey: await generateKeyPair(), refreshToken: 'r1', issuerUrl: URL_, authServerUrl: URL_, clientId: 'w',
    });
    const cred = { ...sdJwt('urn:pid', { name: 'Ada' }), claims: { name: 'Ada' }, holderKey: key, issuer: URL_, grantId: 'g', reusePolicy: policy, ...more };
    await saveCredential(cred);
    return cred;
}

describe('how many copies', () => {
    const of = (batch?: number, wanted?: number) => copiesToAskFor(
        { batch_credential_issuance: batch ? { batch_size: batch } : undefined } as CredentialIssuerMetadata,
        { credential_metadata: wanted ? { credential_reuse_policy: { id: '', options: [{ details: ['once_only'], batch_size: wanted }] } } : {} } as CredentialConfiguration);
    it('is what the issuer wants, up to what it accepts, and never more than ten', () => {
        expect([of(), of(5), of(5, 3), of(5, 9), of(50, 50), of(undefined, 4)]).toEqual([1, 5, 3, 5, 10, 1]);
    });
});

describe('renewing', () => {
    it('is needed when few copies are left, or when they expire soon', async () => {
        const cred = await held({ spare: [] });
        expect(needsRenewal(cred)).toBe(true);
        expect(needsRenewal({ ...cred, revoked: true })).toBe(false);
        expect(needsRenewal({ ...cred, grantId: undefined })).toBe(false);
        const copy = { raw: '', key: cred.holderKey };
        expect(needsRenewal({ ...cred, spare: [copy] })).toBe(false);
        expect(needsRenewal({ ...cred, spare: [copy], seen: true })).toBe(true);
        const timed = { ...cred, reusePolicy: { id: '', options: [{ details: ['limited_time'], reissue_trigger_lifetime_left: 3600 }] } };
        const until = (minutes: number) => ({ ...timed, metadata: { ...cred.metadata, expiresAt: new Date(Date.now() + minutes * 60_000).toISOString() } });
        expect([needsRenewal(until(90)), needsRenewal(until(30))]).toEqual([false, true]);
    });

    it('gets new copies with the refresh token, says what changed, and destroys the old key', async () => {
        const cred = await held();
        name = 'Grace';
        await expect(renew(cred, 'PID', false)).resolves.toEqual(['name']);
        const now = (await getCredential(cred.id))!;
        expect(now.claims.name).toBe('Grace');
        expect(now.spare).toHaveLength(3);
        expect(deleted).toEqual([(cred.holderKey as { id: string }).id]);
        expect((await getGrant('g'))!.refreshToken).toBe('r2');
        const token = requests.find(r => r.path === '/token')!;
        expect(Object.fromEntries(new URLSearchParams(token.body))).toEqual({ grant_type: 'refresh_token', refresh_token: 'r1', client_id: 'w' });
        expect(Object.keys(token.headers)).toEqual(expect.arrayContaining(['DPoP', 'OAuth-Client-Attestation', 'OAuth-Client-Attestation-PoP']));
        expect((await getAllActivity())[0].transaction).toMatchObject({ transactionType: 'CredentialReissuance', isUserTriggered: false });
    });

    it('keeps the credential when the issuer refuses, and does not insist', async () => {
        const cred = await held();
        status = 400;
        await renewAll(() => 'PID', () => {});
        await renewAll(() => 'PID', () => {});
        expect(requests.filter(r => r.path === '/token')).toHaveLength(1);
        expect(await getCredential(cred.id)).toMatchObject({ rawSdJwt: cred.rawSdJwt });
        expect((await getAllActivity()).map(a => a.type)).toEqual(['failed']);
    });

    it('asks the person when the wallet has doubts about the issuer', async () => {
        const cred = await held();
        checkedIssuer = { ...checkedIssuer, warnings: ['The identity of this issuer could not be verified.'] };
        await expect(renew(cred, 'PID', false)).rejects.toThrow('could not be verified');
        expect(requests).toEqual([]);
        await expect(renew(cred, 'PID', true, () => true)).resolves.toEqual([]);
    });

    it('renews without the person when only the list of revoked certificates cannot be read', async () => {
        const cred = await held();
        const unknown = 'The wallet could not check that the certificate of this service is still valid.';
        checkedIssuer = { ...checkedIssuer, warnings: [unknown, 'The identity of this issuer could not be verified.'] };
        await renewAll(() => 'PID', () => {});
        expect(requests).toEqual([]);
        await saveGrant({ ...(await getGrant('g'))!, triedAt: 0 });
        checkedIssuer = { ...checkedIssuer, warnings: [unknown] };
        await renewAll(() => 'PID', () => {});
        expect((await getCredential(cred.id))!.spare).toHaveLength(3);
    });

    it('does not bring back a credential that the person deleted meanwhile', async () => {
        const cred = await held();
        const { deleteCredentialById } = await import('./storage');
        await deleteCredentialById(cred.id);
        await renew(cred, 'PID', false);
        expect(await getCredential(cred.id)).toBeUndefined();
    });
});

it('keeps the last copy after somebody saw it', async () => {
    const cred = await held({ spare: [] });
    await copyWasSeen(cred.id);
    expect(await getCredential(cred.id)).toMatchObject({ rawSdJwt: cred.rawSdJwt, seen: true });
    expect(deleted).toEqual([]);
});

it('compares the data of the person, not the dates of the credential', () => {
    expect(changedClaims({ a: 1, b: { c: 1 }, iat: 1, d: 1 }, { a: 1, b: { c: 2 }, iat: 2, e: 1 })).toEqual(['b', 'd', 'e']);
});

it('revokes a credential in all its formats', async () => {
    const cred = await held();
    const other = await held({ id: 'other' });
    await expect(revokeOwn(cred)).resolves.toHaveLength(2);
    expect(requests.at(-1)).toMatchObject({ path: '/revoke', body: 'refresh_token=r1' });
    expect((await getCredential(other.id))!.revoked).toBe(true);
});
