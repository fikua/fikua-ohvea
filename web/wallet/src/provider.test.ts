import { beforeEach, describe, expect, it, vi } from 'vitest';
import { SESSION_KEY, UNIT_KEY } from './constants';
import { generateKeyPair } from './crypto';
import { activate, createKeys, deleteKeys, hasSession, login, ProviderError, revokeWallet, signAll, type RemoteKey } from './provider';
import { base64urlEncode } from './utils';

const b64 = (text: string) => base64urlEncode(new TextEncoder().encode(text));
const calls: { path: string; body: Record<string, unknown>; token: string | null }[] = [];
let answers: Record<string, (body: Record<string, unknown>) => unknown>;
const refusal = (error: string, reason?: string) => new Response(JSON.stringify({ error, reason }), { status: 401 });
const get = vi.fn();
const create = vi.fn();
const remote: RemoteKey = { id: 'k1', jwk: {} };

beforeEach(() => {
    sessionStorage.clear();
    localStorage.clear();
    calls.length = 0;
    const ceremony = (publicKey: object) => ({ id: 'c1', options: { publicKey: { challenge: b64('challenge'), ...publicKey } } });
    answers = {
        'account/begin': () => ceremony({ rp: { name: 'x' }, user: { id: b64('user'), name: 'x' } }),
        'account/finish': () => ({ session: 's1', unit_id: 'unit-1', revocation_code: 'ABCD' }),
        'login/begin': () => ceremony({ allowCredentials: [] }),
        'login/finish': () => ({ session: 's2', unit_id: 'unit-1' }),
        'sign/begin': () => ceremony({ allowCredentials: [{ id: b64('cred'), type: 'public-key' }] }),
        'sign/finish': () => ({ signatures: [b64('remote-signature')] }),
        keys: () => ({ keys: [remote], key_attestation: 'ka' }),
        'keys/delete': () => ({}),
        revoke: () => ({}),
    };
    vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
        const path = url.split('/wallet-provider/')[1];
        const body = JSON.parse(init.body as string);
        calls.push({ path, body, token: new Headers(init.headers).get('Authorization') });
        const answer = answers[path](body);
        return answer instanceof Response ? answer : new Response(JSON.stringify(answer));
    });
    vi.stubGlobal('PublicKeyCredential', class {});
    const bytes = (text: string) => new TextEncoder().encode(text).buffer;
    const response = { clientDataJSON: bytes('data'), attestationObject: bytes('object'), authenticatorData: bytes('auth'), signature: bytes('sig'), userHandle: null };
    for (const f of [get, create]) f.mockReset().mockResolvedValue({ id: 'cred', rawId: bytes('cred'), type: 'public-key', response });
    Object.defineProperty(navigator, 'credentials', { value: { get, create }, configurable: true });
});

const paths = () => calls.map(c => c.path);

describe('the account of the wallet', () => {
    it('opens with a new passkey, and gives the revocation code', async () => {
        await expect(activate()).resolves.toEqual({ revocationCode: 'ABCD' });
        expect(new TextDecoder().decode(create.mock.calls[0][0].publicKey.challenge)).toBe('challenge');
        expect(calls[1].body).toMatchObject({ id: 'c1', credential: { id: 'cred', response: { clientDataJSON: b64('data'), attestationObject: b64('object') } } });
        expect(hasSession()).toBe(true);
    });

    it('says why a revoked wallet does not open', async () => {
        answers['login/finish'] = () => refusal('wallet_revoked', 'operator');
        await expect(login()).rejects.toMatchObject({ code: 'wallet_revoked', reason: 'operator' });
        expect(hasSession()).toBe(false);
    });

    it('does nothing when the person does not confirm, or without passkeys', async () => {
        get.mockRejectedValue(new Error('NotAllowedError'));
        await expect(login()).rejects.toMatchObject({ code: 'cancelled' });
        vi.stubGlobal('PublicKeyCredential', undefined);
        await expect(login()).rejects.toMatchObject({ code: 'no_passkey' });
        expect(paths()).toEqual(['login/begin', 'login/begin']);
    });

    it('ends the session after five minutes without use', () => {
        sessionStorage.setItem(SESSION_KEY, JSON.stringify({ token: 't', last: Date.now() - 5 * 60_000 }));
        expect(hasSession()).toBe(false);
    });

    it('asks who the person is when the provider ended the session, and goes on', async () => {
        await login();
        let first = true;
        const keys = answers.keys;
        answers.keys = body => { if (first) { first = false; return refusal('login_required'); } return keys(body); };
        await expect(createKeys(1, 'n')).resolves.toMatchObject({ attestation: 'ka' });
        expect(paths().slice(2)).toEqual(['keys', 'login/begin', 'login/finish', 'keys']);
        expect(calls.at(-1)!.token).toBe('Bearer s2');
    });

    it('says that the provider does not answer', async () => {
        vi.stubGlobal('fetch', async () => { throw new TypeError('network'); });
        await expect(login()).rejects.toBeInstanceOf(ProviderError);
    });
});

describe('two wallets of one person', () => {
    it('keeps nothing of an answer that is not an account', async () => {
        for (const answer of [{ session: 's1' }, { session: '<b>', unit_id: 'unit-1' }, { session: 's1', unit_id: 'x'.repeat(129) }]) {
            answers['login/finish'] = () => answer;
            await expect(login()).rejects.toBeInstanceOf(ProviderError);
            expect(hasSession()).toBe(false);
            expect(localStorage.getItem(UNIT_KEY)).toBeNull();
        }
    });

    it('opens and revokes only the wallet of this browser', async () => {
        await login();
        expect(calls.at(-1)!.body).not.toHaveProperty('unit_id'); // it does not know it yet
        await login();
        expect(calls.at(-1)!.body).toMatchObject({ unit_id: 'unit-1' });
        await revokeWallet();
        expect(calls.at(-1)).toMatchObject({ path: 'revoke', body: { unit_id: 'unit-1' } });
        expect(hasSession()).toBe(false);
    });

    it('does not revoke with the passkey of the other one', async () => {
        await activate();
        sessionStorage.clear();
        answers['login/finish'] = body => body.unit_id === 'unit-1' ? refusal('another_wallet') : { session: 's9', unit_id: 'unit-9' };
        await expect(revokeWallet()).rejects.toMatchObject({ code: 'another_wallet', message: expect.stringContaining('another wallet') });
        expect(paths()).not.toContain('revoke');
        expect(localStorage.getItem(UNIT_KEY)).toBe('unit-1');
        expect(hasSession()).toBe(false);
    });

    it('says that the network has too many new wallets', async () => {
        answers['account/begin'] = () => refusal('too_many_wallets');
        await expect(activate()).rejects.toMatchObject({ code: 'too_many_wallets', message: expect.stringContaining('from this network today') });
    });

    it('says that there is no room for more keys', async () => {
        await login();
        for (const [code, message] of [['too_many_keys', 'Delete one'], ['too_many_keys_today', 'tomorrow'], ['too_many_keys_network', 'all its wallets together'], ['no_room', 'hola@fikua.com']]) {
            answers.keys = () => refusal(code);
            await expect(createKeys(1, 'n')).rejects.toMatchObject({ code, message: expect.stringContaining(message) });
        }
    });
});

describe('signatures', () => {
    it('confirms once, sends only digests, and signs with the keys of an earlier version here', async () => {
        await login();
        get.mockClear();
        const local = await generateKeyPair();
        const data = new TextEncoder().encode('what is signed');
        const [a, b] = await signAll([{ key: local, data }, { key: remote, data }]);
        expect(get).toHaveBeenCalledTimes(1);
        await expect(crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, local.publicKey, a as Uint8Array<ArrayBuffer>, data)).resolves.toBe(true);
        expect(new TextDecoder().decode(b)).toBe('remote-signature');
        const { items } = calls.find(c => c.path === 'sign/begin')!.body as { items: { key_id: string; digest: string }[] };
        expect(items).toEqual([{ key_id: 'k1', digest: base64urlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', data))) }]);
        expect(JSON.stringify(calls)).not.toContain(b64('what is signed'));
    });

    it('does not talk to the provider when every key is here', async () => {
        await signAll([{ key: await generateKeyPair(), data: new Uint8Array(1) }]);
        expect(calls).toEqual([]);
    });
});

it('does not ask for the passkey only to destroy keys', async () => {
    await deleteKeys([remote]);
    expect(calls).toEqual([]);
    await login();
    await deleteKeys([remote]);
    expect(calls.at(-1)).toMatchObject({ path: 'keys/delete', body: { ids: ['k1'] } });
});
