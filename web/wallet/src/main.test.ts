// The wallet as the person uses it: the real page and main.ts, with the network
// and the signature of the request replaced.
import { readFileSync } from 'node:fs';
import { compactDecrypt, exportJWK, generateKeyPair, jwtVerify, type JWK } from 'jose';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { PENDING_PRESENTATION_KEY, SESSION_KEY } from './constants';
import { _resetDbForTest, getAllActivity, saveCredential } from './storage';
import { hide, sdJwt } from './test/credentials';
import type { DcqlQuery } from './types';

let request: Record<string, unknown>;
vi.mock('./protocol', async original => ({
    ...await original<object>(),
    fetchRequestObject: async () => ({ authReq: request, verifier: { name: 'Town hall', organization: 'BCN' } }),
}));

let answerKey: CryptoKey;
const posted = vi.fn();
const $ = (id: string) => document.getElementById(id)!;
const visible = (id: string) => !$(id).classList.contains('hidden');
const holder = () => crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);

beforeEach(async () => {
    vi.resetModules();
    posted.mockReset();
    indexedDB = new IDBFactory();
    _resetDbForTest();
    localStorage.setItem('ohvea-lang', 'en');
    vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener: () => {} }));
    vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
        posted(url, init);
        return new Response('{}');
    });
    const page = new DOMParser().parseFromString(readFileSync('index.html', 'utf8'), 'text/html');
    page.querySelectorAll('script').forEach(s => s.remove());
    document.body.innerHTML = page.body.innerHTML;

    const pair = await generateKeyPair('ECDH-ES', { extractable: true });
    answerKey = pair.privateKey;
    const key: JWK = { ...await exportJWK(pair.publicKey), kid: 'enc', use: 'enc' };
    request = {
        response_type: 'vp_token', response_mode: 'direct_post.jwt', client_id: 'x509_hash:abc', nonce: 'n-1', state: 's-1',
        response_uri: 'https://verifier.test/response',
        client_metadata: { jwks: { keys: [key] }, encrypted_response_enc_values_supported: ['A256GCM'] },
    };
});

async function open(query: DcqlQuery, more: object = {}, clientId = 'x509_hash:abc') {
    Object.assign(request, { dcql_query: query }, more);
    sessionStorage.setItem(SESSION_KEY, '1');
    sessionStorage.setItem(PENDING_PRESENTATION_KEY,
        'openid4vp://?' + new URLSearchParams({ client_id: clientId, request_uri: 'https://verifier.test/request' }));
    await import('./main');
    await vi.waitFor(() => { if (!visible('flow-consent') && !visible('flow-error')) throw new Error('waiting'); });
}

const both: DcqlQuery = {
    credentials: ['pid', 'padro'].map((id, i) => ({
        id, format: 'dc+sd-jwt', meta: { vct_values: ['urn:' + id] }, claims: [{ path: [i ? 'city' : 'name'] }],
    })),
};

async function hold() {
    const pid = sdJwt('urn:pid', { _sd: [await hide('name', 'Ada'), await hide('email', 'ada@example.test')] }, { holderKey: await holder() });
    const padro = sdJwt('urn:padro', { _sd: [await hide('city', 'Barcelona')] }, { credentialConfigId: 'padro', holderKey: await holder() });
    await saveCredential(pid);
    await saveCredential(padro);
    return { pid, padro };
}

describe('sharing two credentials', () => {
    it('sends both, encrypted, each signed with its own key, when the person accepts', async () => {
        const held = await hold();
        await open(both);
        expect($('consent-claims').textContent).toContain('Ada');
        expect($('consent-claims').textContent).toContain('Barcelona');
        expect($('consent-claims').textContent).not.toContain('ada@example.test');
        expect(posted).not.toHaveBeenCalled();

        $('btn-consent-accept').click();
        await vi.waitFor(() => { if (!visible('flow-done')) throw new Error('waiting'); });
        const [url, init] = posted.mock.calls[0];
        expect(url).toBe('https://verifier.test/response');
        const { plaintext } = await compactDecrypt(new URLSearchParams(init.body).get('response')!, answerKey);
        const { vp_token, state } = JSON.parse(new TextDecoder().decode(plaintext));
        expect(state).toBe('s-1');
        expect(Object.keys(vp_token)).toEqual(['pid', 'padro']);
        for (const id of ['pid', 'padro'] as const) {
            const parts = vp_token[id][0].split('~');
            expect(parts).toHaveLength(3); // the credential, one disclosure and the signature
            const { payload } = await jwtVerify(parts[2], held[id].holderKey.publicKey, { audience: 'x509_hash:abc' });
            expect(payload.nonce).toBe('n-1');
        }
        expect((await getAllActivity()).filter(a => a.type === 'presented')).toHaveLength(2);
    });

    it('sends nothing when the person declines', async () => {
        await hold();
        await open(both);
        $('btn-consent-reject').click();
        await vi.waitFor(() => { if (!visible('screen-wallet')) throw new Error('waiting'); });
        expect(posted).not.toHaveBeenCalled();
    });
});

describe('a request that the wallet does not answer', () => {
    const one: DcqlQuery = { credentials: [both.credentials[0]] };
    it.each<[string, DcqlQuery, object, string, string]>([
        ['a claim is missing', { credentials: [{ ...both.credentials[0], claims: [{ path: ['phone'] }] }] }, {}, 'x509_hash:abc', 'does not have all the data'],
        ['no credential of the type', { credentials: [{ id: 'x', format: 'dc+sd-jwt', meta: { vct_values: ['urn:gym'] } }] }, {}, 'x509_hash:abc', 'urn:gym'],
        ['a wrong query', { credentials: [] }, {}, 'x509_hash:abc', 'not well formed'],
        ['another client_id', one, {}, 'x509_hash:other', 'client_id'],
        ['a redirect_uri', one, { redirect_uri: 'https://x.test' }, 'x509_hash:abc', 'redirect_uri'],
        ['transaction_data', one, { transaction_data: ['e30'] }, 'x509_hash:abc', 'transaction_data'],
    ])('%s: says it and sends nothing', async (_, query, more, clientId, message) => {
        await hold();
        await open(query, more, clientId);
        expect(visible('flow-error')).toBe(true);
        expect($('flow-error-msg').textContent).toContain(message);
        expect(posted).not.toHaveBeenCalled();
    });
});
