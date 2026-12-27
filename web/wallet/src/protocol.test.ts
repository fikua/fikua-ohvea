import { afterEach, describe, it, expect, vi } from 'vitest';
import { PRE_AUTH_GRANT } from './constants';
import {
    presentationRequestFromUrl,
    parseCredentialOfferFromUrl,
    analyzeGrant,
    getPreAuthCode,
    getPreAuthTxCode,
    wellKnownUrl, fetchIssuerMetadata, fetchAuthServerMetadata,
    credentialConfig, checkCredentialType, authorizationCode, requestCredential,
} from './protocol';
import type { AuthServerMetadata, CredentialIssuerMetadata, CredentialOffer } from './types';

describe('parseCredentialOfferFromUrl', () => {
    it('parses credential_offer from query params (by_value)', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['eu.europa.ec.eudi.pid.1'],
            grants: {
                [PRE_AUTH_GRANT]: {
                    'pre-authorized_code': 'abc123',
                },
            },
        };
        const params = new URLSearchParams({
            credential_offer: JSON.stringify(offer),
        });

        const result = parseCredentialOfferFromUrl(params);
        expect(result).not.toBeNull();
        expect(result!.source).toBe('by_value');
        expect(result!.offer).toEqual(offer);
        expect(result!.offerUri).toBeUndefined();
    });

    it('parses credential_offer_uri from query params (by_reference)', () => {
        const uri = 'https://issuer.example.com/offers/123';
        const params = new URLSearchParams({
            credential_offer_uri: uri,
        });

        const result = parseCredentialOfferFromUrl(params);
        expect(result).not.toBeNull();
        expect(result!.source).toBe('by_reference');
        expect(result!.offerUri).toBe(uri);
        expect(result!.offer).toBeUndefined();
    });

    it('returns null when no offer params present', () => {
        const params = new URLSearchParams({ code: 'xyz', state: 'abc' });
        expect(parseCredentialOfferFromUrl(params)).toBeNull();
    });

    it('prefers credential_offer over credential_offer_uri', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
        };
        const params = new URLSearchParams({
            credential_offer: JSON.stringify(offer),
            credential_offer_uri: 'https://issuer.example.com/offers/123',
        });

        const result = parseCredentialOfferFromUrl(params);
        expect(result!.source).toBe('by_value');
    });

    it('handles URL-encoded credential_offer', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
        };
        const encoded = encodeURIComponent(JSON.stringify(offer));
        const params = new URLSearchParams(`credential_offer=${encoded}`);

        const result = parseCredentialOfferFromUrl(params);
        expect(result!.offer!.credential_issuer).toBe('https://issuer.example.com');
    });
});

describe('analyzeGrant', () => {
    it('detects pre-authorized_code grant', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {
                [PRE_AUTH_GRANT]: {
                    'pre-authorized_code': 'code123',
                },
            },
        };

        const grant = analyzeGrant(offer);
        expect(grant.type).toBe('pre-authorized_code');
        expect((grant.data as { 'pre-authorized_code': string })['pre-authorized_code']).toBe('code123');
    });

    it('detects authorization_code grant', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {
                authorization_code: { issuer_state: 'state123' },
            },
        };

        const grant = analyzeGrant(offer);
        expect(grant.type).toBe('authorization_code');
        expect((grant.data as { issuer_state?: string }).issuer_state).toBe('state123');
    });

    it('prefers pre-authorized_code when both grants present', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {
                [PRE_AUTH_GRANT]: { 'pre-authorized_code': 'pre-code' },
                authorization_code: { issuer_state: 'state' },
            },
        };

        const grant = analyzeGrant(offer);
        expect(grant.type).toBe('pre-authorized_code');
    });

    it('throws when no supported grant type found', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
        };
        expect(() => analyzeGrant(offer)).toThrow('No supported grant type');
    });

    it('throws when grants is empty object', () => {
        const offer: CredentialOffer = {
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {},
        };
        expect(() => analyzeGrant(offer)).toThrow('No supported grant type');
    });
});

describe('getPreAuthCode', () => {
    it('extracts pre-authorized_code from grant data', () => {
        const grant = analyzeGrant({
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {
                [PRE_AUTH_GRANT]: { 'pre-authorized_code': 'my-code' },
            },
        });
        expect(getPreAuthCode(grant)).toBe('my-code');
    });
});

describe('getPreAuthTxCode', () => {
    it('returns tx_code config when present', () => {
        const grant = analyzeGrant({
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {
                [PRE_AUTH_GRANT]: {
                    'pre-authorized_code': 'code',
                    tx_code: { length: 6, input_mode: 'numeric', description: 'Enter PIN' },
                },
            },
        });
        const txCode = getPreAuthTxCode(grant);
        expect(txCode).toBeDefined();
        expect(txCode!.length).toBe(6);
        expect(txCode!.input_mode).toBe('numeric');
    });

    it('returns undefined when no tx_code', () => {
        const grant = analyzeGrant({
            credential_issuer: 'https://issuer.example.com',
            credential_configuration_ids: ['pid'],
            grants: {
                [PRE_AUTH_GRANT]: { 'pre-authorized_code': 'code' },
            },
        });
        expect(getPreAuthTxCode(grant)).toBeUndefined();
    });
});

describe('presentationRequestFromUrl', () => {
    it('turns the wallet URL query into the openid4vp request it carries', () => {
        const params = new URLSearchParams('?client_id=x509_hash%3Aabc&request_uri=https%3A%2F%2Frp.example%2Foid4vp%2Fv1%2Frequest%2F1');
        const uri = presentationRequestFromUrl(params);
        expect(uri).toMatch(/^openid4vp:\/\/\?/);
        const q = new URLSearchParams(uri!.substring(uri!.indexOf('?')));
        expect(q.get('client_id')).toBe('x509_hash:abc');
        expect(q.get('request_uri')).toBe('https://rp.example/oid4vp/v1/request/1');
    });

    it('returns null when the URL carries no request', () => {
        expect(presentationRequestFromUrl(new URLSearchParams('?credential_offer_uri=x'))).toBeNull();
    });
});

describe('issuance as OpenID4VCI 1.0 and HAIP ask (#101)', () => {
    afterEach(() => vi.restoreAllMocks());
    const answer = (body: unknown) => vi.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(JSON.stringify(body)));

    it.each([
        ['https://issuer.example.com', 'https://issuer.example.com/.well-known/x'],
        ['https://issuer.example.com/', 'https://issuer.example.com/.well-known/x'],
        ['https://issuer.example.com:8443/tenant/a', 'https://issuer.example.com:8443/.well-known/x/tenant/a'],
    ])('the metadata of %s are at %s', (identifier, url) => {
        expect(wellKnownUrl(identifier, 'x')).toBe(url);
    });

    it('takes only the metadata of the issuer and of the server that it asked', async () => {
        const url = 'https://issuer.example.com/a';
        const fetched = answer({ credential_issuer: url, issuer: url });
        await expect(fetchIssuerMetadata(url)).resolves.toMatchObject({ credential_issuer: url });
        await expect(fetchAuthServerMetadata(url)).resolves.toMatchObject({ issuer: url });
        expect(fetched.mock.calls.map(c => c[0])).toEqual([
            'https://issuer.example.com/.well-known/openid-credential-issuer/a',
            'https://issuer.example.com/.well-known/oauth-authorization-server/a',
        ]);
        answer({ credential_issuer: 'https://evil.example.com', issuer: 'https://evil.example.com' });
        await expect(fetchIssuerMetadata(url)).rejects.toThrow('another issuer');
        await expect(fetchAuthServerMetadata(url)).rejects.toThrow('another issuer');
    });

    it('sends the key proof in proofs', async () => {
        const fetched = answer({ credentials: [] });
        await requestCredential('https://issuer.example.com/credential', 'at', 'DPoP', 'pid', 'the-jwt');
        expect(JSON.parse(fetched.mock.calls[0][1]!.body as string)).toEqual({ credential_configuration_id: 'pid', proofs: { jwt: ['the-jwt'] } });
    });

    it('refuses an offer of a credential that the issuer does not have', () => {
        const meta = { credential_configurations_supported: { pid: { format: 'dc+sd-jwt' } } } as unknown as CredentialIssuerMetadata;
        expect(credentialConfig(meta, 'pid').format).toBe('dc+sd-jwt');
        expect(() => credentialConfig(meta, 'other')).toThrow('does not have');
        expect(() => credentialConfig({} as CredentialIssuerMetadata, 'pid')).toThrow('does not have');
    });

    it('stores only a credential of the type it asked for', () => {
        const sdJwt = { format: 'dc+sd-jwt', vct: 'urn:eudi:pid:1' };
        const mdoc = { format: 'mso_mdoc', doctype: 'eu.europa.ec.eudi.pid.1' };
        expect(() => checkCredentialType(sdJwt, 'urn:eudi:pid:1')).not.toThrow();
        expect(() => checkCredentialType(mdoc, 'eu.europa.ec.eudi.pid.1')).not.toThrow();
        for (const [config, type] of [
            [sdJwt, 'urn:other:1'], [sdJwt, ''], [sdJwt, null], [mdoc, 'urn:eudi:pid:1'], [{ format: 'dc+sd-jwt' }, ''],
        ] as const) expect(() => checkCredentialType(config, type)).toThrow('another type');
    });

    describe('the answer of the authorization server', () => {
        const flow = (supported?: boolean) => ({ state: 's1', authMeta: {
            issuer: 'https://as.example.com', token_endpoint: '', authorization_response_iss_parameter_supported: supported,
        } as AuthServerMetadata });
        const read = (query: string, supported = true) => () => authorizationCode(new URLSearchParams(query), flow(supported));
        const iss = 'iss=https%3A%2F%2Fas.example.com';

        it('gives the code', () => {
            expect(read(`code=c1&state=s1&${iss}`)()).toBe('c1');
            expect(read('code=c1&state=s1', false)()).toBe('c1');
        });
        it.each([
            ['from another server', 'code=c1&state=s1&iss=https%3A%2F%2Fevil.example.com', 'another server'],
            ['without the server it must name', 'code=c1&state=s1', 'another server'],
            ['to another request', `code=c1&state=s2&${iss}`, 'state mismatch'],
            ['to no request', `code=c1&${iss}`, 'state mismatch'],
            ['that says the person refused', `error=access_denied&state=s1&${iss}`, 'was cancelled'],
            ['with another error, also with a code', `error=server_error&code=c1&state=s1&${iss}`, 'could not authorize'],
            ['with no code', `state=s1&${iss}`, 'could not authorize'],
            ['an error that comes from another server', 'error=access_denied&state=s1&iss=https%3A%2F%2Fevil.example.com', 'another server'],
        ])('refuses an answer %s', (_, query, message) => {
            expect(read(query)).toThrow(message);
        });
        it('checks the server also when it did not promise to say it', () => {
            expect(read('code=c1&state=s1&iss=https%3A%2F%2Fevil.example.com', false)).toThrow('another server');
        });
    });
});
