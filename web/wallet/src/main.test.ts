// The wallet as the person uses it: the real page and main.ts, with the network
// and the signature of the request replaced.
import { readFileSync } from 'node:fs';
import { compactDecrypt, CompactEncrypt, exportJWK, generateKeyPair, importJWK, jwtVerify, type JWK } from 'jose';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AUTH_FLOW_KEY, ISSUER_BASE, PENDING_OFFER_KEY, PENDING_PRESENTATION_KEY, PRE_AUTH_GRANT, SESSION_KEY } from './constants';
import { exportPublicJwk } from './crypto';
import { _resetDbForTest, getAllActivity, getAllCredentials, saveCredential } from './storage';
import { hide, hideElement, issuer, sdJwt, signedMdoc, signedSdJwt, statusListToken, type Issuer } from './test/credentials';
import type { AuthFlowState, DcqlQuery, StoredCredential } from './types';
import { base64urlDecodeJson } from './utils';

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
    sessionStorage.clear();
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

describe('a credential that can no longer be used', () => {
    const LIST = 'https://issuer.test/list';
    beforeEach(async () => {
        const token = await statusListToken(await issuer(), LIST, [0, 1, 2]);
        vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
            if (url === LIST) return new Response(token);
            posted(url, init);
            return new Response('{}');
        });
    });
    const inList = (idx: number) => sdJwt('urn:pid', { name: 'Ada', status: { status_list: { idx, uri: LIST } } });
    const query = { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['urn:pid'] } }] };

    it('says that it is revoked, and tells the person once', async () => {
        await saveCredential(inList(1));
        await saveCredential(inList(0));
        sessionStorage.setItem(SESSION_KEY, '1');
        await import('./main');
        const labels = () => [...document.querySelectorAll('#credentials-list .credential-status')].map(l => l.textContent).sort();
        await vi.waitFor(() => expect(labels()).toEqual(['REVOKED', 'VALID']));
        await vi.waitFor(() => expect($('activity-list').textContent).toContain('Credential revoked'));
        (document.querySelector('#credentials-list .credential-card') as HTMLElement).click();
        await vi.waitFor(() => { if (!visible('screen-detail')) throw new Error('waiting'); });
        expect((await getAllActivity())).toHaveLength(1);
        expect((await getAllCredentials()).filter(c => c.revoked)).toHaveLength(1);
    });

    it.each<[string, () => StoredCredential]>([
        ['revoked', () => inList(1)], ['suspended', () => inList(2)],
        ['expired', () => ({ ...inList(0), metadata: { alg: '', issuedAt: null, expiresAt: '2020-01-01T00:00:00Z' } })],
    ])('is not offered to a verifier when it is %s', async (_, make) => {
        await saveCredential(make());
        await open(query);
        expect($('flow-error-msg').textContent).toContain('has expired, or the issuer revoked or suspended it');
        expect(posted).not.toHaveBeenCalled();
    });

    it('is offered when its status cannot be known', async () => {
        await saveCredential(inList(900));
        await open(query);
        expect(visible('flow-consent')).toBe(true);
    });
});

describe('receiving a credential', () => {
    const base = ISSUER_BASE;
    const offerOf = (configIds: string[], grants: object) => async () => sessionStorage.setItem(PENDING_OFFER_KEY,
        JSON.stringify({ credential_issuer: base, credential_configuration_ids: configIds, grants }));
    // What the wallet keeps while the person is at the issuer.
    type Answers = Record<string, (init: RequestInit) => unknown>;
    let network = async (path: string, init: RequestInit, answers: Answers) => new Response(JSON.stringify(await answers[path](init)));
    const plainNetwork = network;
    beforeEach(() => { network = plainNetwork; });
    const started = () => JSON.parse(sessionStorage.getItem(AUTH_FLOW_KEY) ?? 'null') as AuthFlowState | null;
    // An issuer that answers with a credential for the key that make() chooses.
    async function receive(make: (holder: JsonWebKey, configId: string) => Promise<string>, configIds = ['pid'], start = offerOf(configIds, { [PRE_AUTH_GRANT]: { 'pre-authorized_code': 'c' } })) {
        const answers: Answers = {
            '/.well-known/openid-credential-issuer': () => ({
                credential_issuer: base, credential_endpoint: base + '/credential', nonce_endpoint: base + '/nonce',
                notification_endpoint: base + '/notification',
                credential_configurations_supported: {
                    pid: { format: 'dc+sd-jwt', vct: 'urn:pid', scope: 'pid' },
                    'pid.mdoc': { format: 'mso_mdoc', doctype: 'pid', scope: 'pid' },
                    old: { format: 'jwt_vc_json', scope: 'pid' },
                },
            }),
            '/.well-known/oauth-authorization-server': () => ({ issuer: base, token_endpoint: base + '/token', authorization_endpoint: 'about:blank' }),
            '/token': () => ({ access_token: 'at', token_type: 'Bearer' }),
            '/nonce': () => ({ c_nonce: 'a-nonce-of-the-issuer' }),
            '/credential': async init => {
                const { proofs, credential_configuration_id } = JSON.parse(init.body as string);
                const { jwk } = base64urlDecodeJson(proofs.jwt[0].split('.')[0]) as { jwk: JsonWebKey };
                return { credentials: [{ credential: await make(jwk, credential_configuration_id) }], notification_id: 'n' };
            },
            '/notification': init => { posted(JSON.parse(init.body as string).event); return {}; },
        };
        vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) =>
            network(url.replace(base, ''), init, answers));
        sessionStorage.setItem(SESSION_KEY, '1');
        await start();
        await import('./main');
        await vi.waitFor(() => { if (!visible('flow-consent') && !visible('flow-error') && !started()) throw new Error('waiting'); });
    }

    it('stores it when it is correct and the person accepts', async () => {
        const by = await issuer();
        await receive(async jwk => signedSdJwt(by, await holder(), { cnf: { jwk }, _sd: [await hide('name', 'Ada')] }));
        expect($('consent-claims').textContent).toContain('Ada');
        $('btn-consent-accept').click();
        await vi.waitFor(() => expect(posted).toHaveBeenCalledWith('credential_accepted'));
        expect(await getAllCredentials()).toHaveLength(1);
    });

    const both = (by: Issuer, mso: object = {}) => async (jwk: JsonWebKey, configId: string) => configId === 'pid'
        ? signedSdJwt(by, await holder(), { cnf: { jwk }, _sd: [await hide('name', 'Ada')] })
        : signedMdoc(by, { publicKey: await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']) } as CryptoKeyPair,
            { name: 'Ada' }, mso as Record<string, unknown>);

    it('asks for every format that it knows, each with its own key, and shows the data once', async () => {
        await receive(both(await issuer()), ['pid', 'old', 'pid.mdoc']);
        expect($('consent-claims').textContent!.match(/Ada/g)).toHaveLength(1);
        expect($('consent-claims').textContent).toContain('dc+sd-jwt, mso_mdoc');
        $('btn-consent-accept').click();
        await vi.waitFor(() => expect(posted.mock.calls).toEqual([['credential_accepted'], ['credential_accepted']]));
        const stored = await getAllCredentials();
        expect(stored.map(c => c.format).sort()).toEqual(['dc+sd-jwt', 'mso_mdoc']);
        const keys = await Promise.all(stored.map(c => exportPublicJwk(c.holderKey)));
        expect(keys[0].x).not.toBe(keys[1].x);
    });

    // The issuer of Ohvea uses this grant: the person goes to its page and comes back.
    it('asks for every format also when the person goes to the page of the issuer', async () => {
        const make = both(await issuer());
        await receive(make, ['pid', 'pid.mdoc'], offerOf(['pid', 'pid.mdoc'], { authorization_code: { issuer_state: 's' } }));
        const flow = started()!;
        expect(flow.configIds).toEqual(['pid', 'pid.mdoc']);

        vi.resetModules();
        window.history.replaceState({}, '', '/?' + new URLSearchParams({ code: 'c', state: flow.state, iss: base }));
        await import('./main');
        await vi.waitFor(() => { if (!visible('flow-consent')) throw new Error('waiting'); });
        $('btn-consent-accept').click();
        await vi.waitFor(() => expect(posted.mock.calls).toEqual([['credential_accepted'], ['credential_accepted']]));
        expect((await getAllCredentials()).map(c => c.format).sort()).toEqual(['dc+sd-jwt', 'mso_mdoc']);
    });

    it('asks for every format when the person adds a credential', async () => {
        HTMLDialogElement.prototype.showModal ??= () => {};
        HTMLDialogElement.prototype.close ??= () => {};
        await receive(both(await issuer()), [], async () => {
            setTimeout(async () => {
                await vi.waitFor(() => { if (!visible('screen-wallet')) throw new Error('waiting'); });
                $('btn-add-credential').click();
                await vi.waitFor(() => (document.querySelector('.add-credential-item') as HTMLElement).click());
            });
        });
        expect(started()!.configIds).toEqual(['pid', 'pid.mdoc']);
    });

    it('encrypts the request, and reads the encrypted answer, when the issuer offers it', async () => {
        const pair = await generateKeyPair('ECDH-ES', { extractable: true });
        const jwk = { ...await exportJWK(pair.publicKey), kid: 'issuer', use: 'enc', alg: 'ECDH-ES' };
        const types: (string | undefined)[] = [];
        network = async (path, init, answers) => {
            if (path === '/.well-known/openid-credential-issuer') {
                return new Response(JSON.stringify({
                    ...await answers[path](init) as object,
                    credential_request_encryption: { jwks: { keys: [jwk] }, enc_values_supported: ['A256GCM'], encryption_required: false },
                    credential_response_encryption: { alg_values_supported: ['ECDH-ES'], enc_values_supported: ['A256GCM'], encryption_required: false },
                }));
            }
            if (path !== '/credential') return plainNetwork(path, init, answers);
            types.push((init.headers as Record<string, string>)['Content-Type']);
            const body = new TextDecoder().decode((await compactDecrypt(init.body as string, pair.privateKey)).plaintext);
            const { jwk: key, enc } = JSON.parse(body).credential_response_encryption;
            const answer = Uint8Array.from(new TextEncoder().encode(JSON.stringify(await answers[path]({ body }))));
            return new Response(await new CompactEncrypt(answer).setProtectedHeader({ alg: 'ECDH-ES', enc, kid: key.kid })
                .encrypt(await importJWK(key, 'ECDH-ES')), { headers: { 'Content-Type': 'application/jwt' } });
        };
        await receive(both(await issuer()), ['pid', 'pid.mdoc']);
        expect($('flow-error-msg').textContent).toBe('');
        expect($('consent-claims').textContent).toContain('Ada');
        expect(types).toEqual(['application/jwt', 'application/jwt']);
    });

    it('stores none when the person declines', async () => {
        await receive(both(await issuer()), ['pid', 'pid.mdoc']);
        $('btn-consent-reject').click();
        await vi.waitFor(() => expect(posted.mock.calls).toEqual([['credential_deleted'], ['credential_deleted']]));
        expect(await getAllCredentials()).toHaveLength(0);
    });

    it('offers the correct one when the other is wrong, and leaves it in the activity', async () => {
        await receive(both(await issuer(), { docType: 'other' }), ['pid', 'pid.mdoc']);
        $('btn-consent-accept').click();
        await vi.waitFor(() => expect(posted.mock.calls).toEqual([['credential_failure'], ['credential_accepted']]));
        expect((await getAllCredentials()).map(c => c.format)).toEqual(['dc+sd-jwt']);
        expect((await getAllActivity()).some(a => a.type === 'failed')).toBe(true);
    });

    it('says that it knows none of the formats', async () => {
        await receive(both(await issuer()), ['old']);
        expect($('flow-error-msg').textContent).toContain('does not know the format');
    });

    it('shows and keeps each country in its place', async () => {
        const by = await issuer();
        await receive(async jwk => signedSdJwt(by, await holder(), {
            cnf: { jwk },
            address: { country: 'ES', _sd: [await hide('locality', 'Barcelona')] },
            _sd: [await hide('place_of_birth', { _sd: [await hide('country', 'FR'), await hide('locality', 'Lyon')] }),
                await hide('nationalities', [await hideElement('FR'), await hideElement('ES')])],
        }));
        const shown = Object.fromEntries([...document.querySelectorAll('.consent-claim')]
            .map(row => [...row.children].map(c => c.textContent)));
        expect(shown).toEqual({
            Address: 'Country: ES, Locality: Barcelona', 'Place Of Birth': 'Country: FR, Locality: Lyon', Nationalities: 'FR, ES',
        });
        $('btn-consent-accept').click();
        await vi.waitFor(() => expect(posted).toHaveBeenCalledWith('credential_accepted'));
        expect((await getAllCredentials())[0].claims).toMatchObject({
            address: { country: 'ES', locality: 'Barcelona' }, place_of_birth: { country: 'FR', locality: 'Lyon' }, nationalities: ['FR', 'ES'],
        });
    });

    it.each<[string, object, string]>([
        ['for another key', {}, 'not for this wallet'],
        ['of another type', { vct: 'urn:other' }, 'another type'],
    ])('does not store one %s, and tells the issuer', async (_, payload, message) => {
        const by = await issuer();
        await receive(async () => signedSdJwt(by, await holder(), { cnf: { jwk: await exportPublicJwk(await holder()) }, ...payload }));
        expect($('flow-error-msg').textContent).toContain(message);
        expect(await getAllCredentials()).toHaveLength(0);
        expect(posted).toHaveBeenCalledWith('credential_failure');
    });
});
