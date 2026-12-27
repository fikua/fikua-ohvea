import { afterEach, describe, expect, it, vi } from 'vitest';
import {
    wellKnownUrl, fetchIssuerMetadata, fetchAuthServerMetadata,
    credentialConfig, checkCredentialType, authorizationCode, requestCredential,
} from './protocol';
import type { AuthServerMetadata, CredentialIssuerMetadata } from './types';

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
