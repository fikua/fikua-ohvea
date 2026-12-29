// The wallet as the person uses it: the real page and main.ts, with the network
// and the signature of the request replaced.
import { readFileSync } from 'node:fs';
import { compactDecrypt, CompactEncrypt, exportJWK, generateKeyPair, importJWK, jwtVerify, type JWK } from 'jose';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AUTH_FLOW_KEY, ISSUER_BASE, PENDING_OFFER_KEY, PENDING_PRESENTATION_KEY, PRE_AUTH_GRANT, SESSION_KEY } from './constants';
import { exportPublicJwk } from './crypto';
import { _resetDbForTest, getAllActivity, getAllCredentials, saveCredential } from './storage';
import { deleted, dialogs, fake } from './test/provider';
import { hide, hideElement, issuer, sdJwt, signedMdoc, signedSdJwt, statusListToken, type Issuer } from './test/credentials';
import { publicJwk } from './provider';
import type { AuthFlowState, DcqlQuery, StoredCredential } from './types';
import { base64urlDecodeJson } from './utils';

let request: Record<string, unknown>;
const verifier = { name: 'Town hall', organization: 'BCN', identifier: 'VATES-Q1', country: 'ES', service: 'padro', warnings: [] as string[] };
vi.mock('./protocol', async original => ({
    ...await original<object>(),
    fetchRequestObject: async () => ({ authReq: request, verifier }),
}));
const account = { activate: vi.fn<() => Promise<{ revocationCode: string }>>(), login: vi.fn<() => Promise<void>>() };
vi.mock('./provider', async original => ({
    ...await original<object>(), ...fake, activate: () => account.activate(), login: () => account.login(),
}));
// What the register says of the verifier, and whether the issuer is in a list.
let registration: unknown;
vi.mock('./registration', async original => ({ ...await original<object>(), checkRegistration: async () => registration }));
let listed: () => Promise<string>;
vi.mock('./trust', async original => ({ ...await original<object>(), findIssuer: () => listed() }));

const session = () => sessionStorage.setItem(SESSION_KEY, JSON.stringify({ token: 't', last: Date.now() }));
const waitFor = (id: string) => vi.waitFor(() => { if (!visible(id)) throw new Error('waiting for ' + id); });
const accept = () => {
    const box = document.getElementById('consent-understood');
    if (box) box.click();
    $('btn-consent-accept').click();
};

let answerKey: CryptoKey;
const posted = vi.fn();
const $ = (id: string) => document.getElementById(id)!;
const visible = (id: string) => !$(id).classList.contains('hidden');
const holder = () => crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);

beforeEach(async () => {
    vi.resetModules();
    posted.mockReset();
    indexedDB = new IDBFactory();
    dialogs();
    verifier.warnings = [];
    listed = async () => 'Provider';
    registration = { x5c: [], registration: {
        name: 'Barcelona City Council', sub: 'VATES-Q1', service_id: 'padro', service_name: 'Census', support_uri: 'mailto:dpo@bcn.test',
        purpose: [{ lang: 'en', value: 'To check where you live' }], privacy_policy: 'https://bcn.test/privacy',
        supervisory_authority: { name: 'APDCAT', email: 'apd@cat.test' },
        credentials: ['pid', 'padro', 'gym'].map(t => ({ format: 'dc+sd-jwt', meta: { vct_values: ['urn:' + t] },
            claim: [{ path: ['name'] }, { path: ['city'] }, { path: ['phone'] }] })),
    } };
    _resetDbForTest();
    sessionStorage.clear();
    localStorage.clear();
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
    session();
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
            const { payload } = await jwtVerify(parts[2], (held[id].holderKey as CryptoKeyPair).publicKey, { audience: 'x509_hash:abc' });
            expect(payload.nonce).toBe('n-1');
        }
        expect((await getAllActivity()).filter(a => a.type === 'presented')).toHaveLength(1);
    });

    it('sends nothing when the person declines', async () => {
        await hold();
        await open(both);
        $('btn-consent-reject').click();
        await vi.waitFor(() => { if (!visible('screen-wallet')) throw new Error('waiting'); });
        expect(posted).not.toHaveBeenCalled();
    });
});

describe('what the person knows before sharing', () => {
    const one: DcqlQuery = { credentials: [both.credentials[0]] };
    const button = () => $('btn-consent-accept') as HTMLButtonElement;

    it('names the registered service, its purpose and its privacy policy, without warnings', async () => {
        await hold();
        await open(one);
        expect($('consent-issuer').textContent).toContain('Barcelona City Council');
        expect($('consent-issuer').textContent).toContain('To check where you live');
        expect($('consent-issuer').querySelector('a')!.href).toBe('https://bcn.test/privacy');
        expect(visible('consent-warnings')).toBe(false);
        expect(button().disabled).toBe(false);
    });

    it.each<[string, () => unknown, string]>([
        ['has no correct registration', () => { registration = 'The wallet could not check what this service registered.'; }, 'could not check what'],
        ['asks for more than it registered', () => { ((registration as { registration: { credentials: unknown[] } }).registration.credentials = []); }, 'more data than it registered: urn:pid'],
        ['has a certificate that could not be checked', () => { verifier.warnings = ['The certificate of this service is not in the public log of certificates.']; }, 'public log'],
        ['is not one that the issuer authorised', async () => {
            const [pid] = await getAllCredentials();
            await saveCredential({ ...pid, disclosurePolicy: { id: 'p', authorized_relying_parties: [{ identifier: 'other', service: 'x' }] } });
        }, 'did not authorise this service'],
    ])('warns when the verifier %s, and waits for the person', async (_, change, message) => {
        await saveCredential(sdJwt('urn:pid', { name: 'Ada' }, { holderKey: await holder() }));
        await change();
        await open(one);
        expect($('consent-warnings').textContent).toContain(message);
        expect(button().disabled).toBe(true);
        $('consent-understood').click();
        expect(button().disabled).toBe(false);
    });
});

describe('the activity', () => {
    const one: DcqlQuery = { credentials: [both.credentials[0]] };

    it('keeps what was asked for and given, never the values, and helps to ask for the deletion', async () => {
        await hold();
        await open(one);
        $('btn-consent-accept').click();
        await waitFor('flow-done');
        const [entry] = await getAllActivity();
        expect(entry.transaction).toMatchObject({
            transactionType: 'Presentation', transactionResult: 'Completed', interactingPartyName: 'Barcelona City Council',
            listOfClaimsRequested: [{ credentialIdentifier: 'urn:pid', claims: ['name'] }], dpaName: 'APDCAT',
        });
        expect(entry.transaction!.listOfClaimsPresented![0].claims).toContain('name');
        expect(JSON.stringify(entry)).not.toContain('Ada');

        const opened = vi.spyOn(window, 'open').mockReturnValue(null);
        (document.querySelector('#activity-list .activity-item') as HTMLElement).click();
        const buttons = () => [...document.querySelectorAll('#activity-detail button')] as HTMLElement[];
        const mails = buttons().filter(b => b.textContent === 'Write a mail');
        mails[0].click();
        mails[1].click();
        expect(opened.mock.calls[0][0]).toMatch(/^mailto:dpo@bcn\.test\?subject=.*Article%2017/);
        expect(opened.mock.calls[1][0]).toMatch(/^mailto:apd@cat\.test\?subject=.*suspicious/);
        await vi.waitFor(async () => expect((await getAllActivity()).map(a => a.transaction!.transactionType).sort())
            .toEqual(['DPAReport', 'DataDeletionRequest', 'Presentation']));
    });

    it('keeps what the person refused and what failed', async () => {
        await hold();
        await open(one);
        $('btn-consent-reject').click();
        await waitFor('screen-wallet');
        const [entry] = await getAllActivity();
        expect(entry).toMatchObject({ type: 'refused', transaction: { transactionResult: 'NotCompleted', listOfClaimsPresented: [] } });
        expect(entry.transaction!.listOfClaimsRequested).toHaveLength(1);
    });
});

describe('copies of a credential', () => {
    it('shows each one once, and destroys its key', async () => {
        const { keys: [a, b] } = await fake.createKeys(2, 'n');
        const raw = sdJwt('urn:pid', { name: 'Ada' }).rawSdJwt;
        const next = sdJwt('urn:pid', { name: 'Ada', n: 2 }).rawSdJwt;
        await saveCredential({ ...sdJwt('urn:pid', {}), rawSdJwt: raw, holderKey: a, spare: [{ raw: next, key: b }] });
        await open({ credentials: [both.credentials[0]] });
        $('btn-consent-accept').click();
        await waitFor('flow-done');
        const [kept] = await getAllCredentials();
        expect(kept).toMatchObject({ rawSdJwt: next, holderKey: b, spare: [] });
        expect(deleted).toContain(a.id);
        expect(deleted).not.toContain(b.id);
    });
});

describe('the lock', () => {
    it('closes the wallet after five minutes without use, and refuses what was waiting', async () => {
        vi.useFakeTimers({ toFake: ['setInterval', 'Date'] });
        try {
            await hold();
            await open({ credentials: [both.credentials[0]] });
            vi.advanceTimersByTime(4 * 60_000);
            expect(visible('screen-login')).toBe(false);
            document.dispatchEvent(new Event('pointerdown'));
            vi.advanceTimersByTime(4 * 60_000);
            expect(visible('screen-login')).toBe(false);
            vi.advanceTimersByTime(2 * 60_000);
            expect(visible('screen-login')).toBe(true);
            await vi.waitFor(async () => expect((await getAllActivity())[0].type).toBe('refused'));
            expect(visible('screen-login')).toBe(true);
            expect(posted).not.toHaveBeenCalled();
        } finally {
            vi.useRealTimers();
        }
    });
});

describe('the revocation code', () => {
    const modal = () => $('revocation-modal') as HTMLDialogElement;
    const code = () => vi.waitFor(() => expect($('revocation-code').textContent).toBe('code-1'));
    // Until the page has chosen its first screen: before that, a test can pass by chance.
    const start = async (first: string) => {
        vi.resetModules();
        for (const id of ['login-phase-start', 'login-phase-create', 'login-phase-install']) $(id).classList.add('hidden');
        await import('./main');
        await waitFor(first);
    };
    const activated = async () => {
        account.activate.mockImplementationOnce(async () => { session(); return { revocationCode: 'code-1' }; });
        account.login.mockImplementation(async () => session());
        await start('login-phase-install');
        $('btn-create-passkey').click();
        await code();
    };
    beforeEach(() => {
        vi.useFakeTimers({ toFake: ['setInterval', 'Date'] });
    });
    afterEach(() => { vi.useRealTimers(); });

    it('is there again when the wallet locks before the person keeps it', async () => {
        await activated();
        const escape = new Event('cancel', { cancelable: true });
        modal().dispatchEvent(escape);
        expect(escape.defaultPrevented).toBe(true);

        vi.advanceTimersByTime(6 * 60_000);
        await waitFor('login-phase-start');
        expect(modal().open).toBe(false);
        expect($('revocation-code').textContent).toBe('');

        $('btn-login').click();
        await code();
        $('btn-revocation-kept').click();
        await waitFor('screen-wallet');
        expect(Object.values(localStorage).join()).not.toContain('code-1');
    });

    it('goes to the start when the person keeps it after the session ended', async () => {
        await activated();
        vi.setSystemTime(Date.now() + 6 * 60_000); // before the wallet looks at the time
        $('btn-revocation-kept').click();
        await waitFor('login-phase-start');
        expect(visible('login-phase-loading')).toBe(false);
        expect(visible('screen-login')).toBe(true);
    });

    it('is there again when the page is loaded again in the same session', async () => {
        localStorage.setItem('fikua_revocation_code', 'code-1');
        session();
        vi.resetModules();
        await import('./main');
        await code();
        expect(visible('screen-wallet')).toBe(false);
        $('btn-revocation-kept').click();
        await waitFor('screen-wallet');
    });

    it('stays, and no new wallet is offered, when the person confirms with an old passkey', async () => {
        localStorage.setItem('fikua_passkey', '{}');
        localStorage.setItem('fikua_revocation_code', 'code-1');
        const { ProviderError } = await import('./provider');
        await start('login-phase-start');
        account.login.mockRejectedValueOnce(new ProviderError('another_wallet', 'This passkey is of another wallet. Use the passkey of this one.'));
        $('btn-login').click();
        await vi.waitFor(() => expect($('login-message').textContent).not.toBe(''));
        await waitFor('login-phase-start');
        expect(visible('login-phase-create')).toBe(false);
        // Only when the provider has lost the wallet of this browser.
        account.login.mockRejectedValueOnce(new ProviderError('account_unknown', 'This wallet is not active. Activate it with a new passkey.'));
        $('btn-login').click();
        await waitFor('login-phase-create');
        expect(localStorage.getItem('fikua_revocation_code')).toBe('code-1');
        // The new wallet has to wait, and the button stays.
        account.activate.mockRejectedValueOnce(new ProviderError('too_many_wallets', 'Too many wallets were activated from this network today. Try again tomorrow.'));
        $('login-message').textContent = '';
        $('btn-create-passkey').click();
        await vi.waitFor(() => expect($('login-message').textContent).toContain('tomorrow'));
        await waitFor('login-phase-create');
        expect(visible('login-phase-start')).toBe(false);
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
        session();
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
                    'urn:padro:1': {
                        format: 'dc+sd-jwt', vct: 'urn:pid', scope: 'padro',
                        credential_metadata: { display: [{ name: 'Register of residents' }] },
                    },
                },
            }),
            '/.well-known/oauth-authorization-server': () => ({ issuer: base, token_endpoint: base + '/token', authorization_endpoint: 'about:blank' }),
            '/token': () => ({ access_token: 'at', token_type: 'Bearer' }),
            '/nonce': () => ({ c_nonce: 'a-nonce-of-the-issuer' }),
            '/credential': async init => {
                const { proofs, credential_configuration_id } = JSON.parse(init.body as string);
                const jwks = (proofs.jwt as string[]).map(p => (base64urlDecodeJson(p.split('.')[0]) as { jwk: JsonWebKey }).jwk);
                const credentials = [];
                for (const jwk of jwks) credentials.push({ credential: await make(jwk, credential_configuration_id) });
                return { credentials, notification_id: 'n' };
            },
            '/notification': init => { posted(JSON.parse(init.body as string).event); return {}; },
        };
        vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) =>
            network(url.replace(base, ''), init, answers));
        session();
        await start();
        await import('./main');
        // The metadata of this issuer are not signed: the wallet warns first.
        const settled = () => vi.waitFor(() => { if (!visible('flow-consent') && !visible('flow-error') && !started()) throw new Error('waiting'); });
        await settled();
        if (!visible('flow-consent')) return;
        expect($('consent-warnings').textContent).toContain('identity of this issuer');
        expect(posted).not.toHaveBeenCalled();
        accept();
        await vi.waitFor(() => {
            const asking = visible('flow-consent') && document.querySelector('#flow-consent h2')!.textContent !== 'Check the issuer';
            if (!asking && !visible('flow-error') && !started()) throw new Error('waiting');
        });
    }

    it('stores it when it is correct and the person accepts', async () => {
        const by = await issuer();
        await receive(async jwk => signedSdJwt(by, await holder(), { cnf: { jwk }, _sd: [await hide('name', 'Ada')] }));
        expect($('consent-claims').textContent).toContain('Ada');
        $('btn-consent-accept').click();
        await vi.waitFor(() => expect(posted).toHaveBeenCalledWith('credential_accepted'));
        expect(await getAllCredentials()).toHaveLength(1);
    });

    it('shows the name that the issuer gives to the credential, and the date of birth', async () => {
        const by = await issuer();
        await receive(async jwk => signedSdJwt(by, await holder(), { cnf: { jwk }, birthdate: '1992-03-14' }), ['urn:padro:1']);
        $('btn-consent-accept').click();
        await vi.waitFor(() => expect($('credentials-list').querySelector('strong')?.textContent).toBe('Register of residents'));
        expect($('credentials-list').textContent).toContain('1992-03-14');
    });

    it('asks for the copies that the issuer wants, each with its own key, with the attestation of the keys', async () => {
        const by = await issuer();
        let copies = 0;
        network = async (path, init, answers) => {
            if (path === '/.well-known/openid-credential-issuer') {
                const meta = await answers[path](init) as { credential_configurations_supported: { pid: object } };
                Object.assign(meta, { batch_credential_issuance: { batch_size: 5 } });
                Object.assign(meta.credential_configurations_supported.pid, {
                    proof_types_supported: { attestation: {} },
                    credential_metadata: { credential_reuse_policy: { id: 'x', options: [{ details: ['once_only'], batch_size: 3, reissue_trigger_unused: 1 }] } },
                });
                return new Response(JSON.stringify(meta));
            }
            if (path !== '/credential') return plainNetwork(path, init, answers);
            const [attestation] = JSON.parse(init.body as string).proofs.attestation as string[];
            const { nonce, keys } = JSON.parse(atob(attestation.split('.')[1])) as { nonce: string; keys: JsonWebKey[] };
            expect(nonce).toBe('a-nonce-of-the-issuer');
            copies = keys.length;
            const credentials = await Promise.all(keys.reverse().map(async jwk => ({ credential: await signedSdJwt(by, await holder(), { cnf: { jwk }, name: 'Ada' }) })));
            return new Response(JSON.stringify({ credentials }));
        };
        await receive(async () => '');
        accept();
        await vi.waitFor(async () => expect(await getAllCredentials()).toHaveLength(1));
        expect(copies).toBe(3);
        const [kept] = await getAllCredentials();
        expect(kept.spare).toHaveLength(2);
        for (const { raw, key } of [{ raw: kept.rawSdJwt, key: kept.holderKey }, ...kept.spare!]) {
            const { cnf } = base64urlDecodeJson(raw.split('.')[1]) as { cnf: { jwk: JsonWebKey } };
            expect(cnf.jwk.x).toBe((await publicJwk(key)).x);
        }
    });

    it.each<[string, Error | null, string]>([
        ['is in no trusted list', null, 'not in the trusted list'],
        ['is in a list that does not answer', new Error('HTTP 503'), 'not available'],
    ])('does not store one whose issuer %s', async (_, error, message) => {
        const by = await issuer();
        const { NotListedError } = await import('./trust');
        listed = async () => { throw error ?? new NotListedError('no'); };
        await receive(async jwk => signedSdJwt(by, await holder(), { cnf: { jwk } }));
        expect($('flow-error-msg').textContent).toContain(message);
        expect(await getAllCredentials()).toHaveLength(0);
    });

    it('asks for nothing when the person does not trust the issuer', async () => {
        sessionStorage.setItem(PENDING_OFFER_KEY, JSON.stringify({
            credential_issuer: base, credential_configuration_ids: ['pid'], grants: { [PRE_AUTH_GRANT]: { 'pre-authorized_code': 'c' } },
        }));
        const paths: string[] = [];
        vi.stubGlobal('fetch', async (url: string) => {
            paths.push(url.replace(base, ''));
            return new Response(JSON.stringify({ credential_issuer: base, credential_configurations_supported: { pid: { format: 'dc+sd-jwt', vct: 'urn:pid' } } }));
        });
        session();
        await import('./main');
        await waitFor('flow-consent');
        $('btn-consent-reject').click();
        await waitFor('screen-wallet');
        expect(paths).toEqual(['/.well-known/openid-credential-issuer']);
        expect((await getAllActivity())[0].type).toBe('failed');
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
        const keys = await Promise.all(stored.map(c => publicJwk(c.holderKey)));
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
