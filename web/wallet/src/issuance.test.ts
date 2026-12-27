import { afterEach, describe, expect, it, vi } from 'vitest';
import { CompactEncrypt, compactDecrypt, exportJWK, generateKeyPair, importJWK, type JWK } from 'jose';
import {
    wellKnownUrl, fetchIssuerMetadata, fetchAuthServerMetadata,
    credentialConfig, checkCredentialType, authorizationCode, requestCredential, credentialEncryption,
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
        await requestCredential('https://issuer.example.com/credential', 'at', 'DPoP', 'pid', { jwt: ['the-jwt'] });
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

describe('encryption of the credential request and of its answer (#97)', () => {
    afterEach(() => vi.restoreAllMocks());
    const offers = async (more: { request?: object; response?: object } = {}) => {
        const pair = await generateKeyPair('ECDH-ES', { crv: 'P-256' });
        const key = { ...await exportJWK(pair.publicKey), kid: 'k1', use: 'enc', alg: 'ECDH-ES' };
        const both = { enc_values_supported: ['A128GCM', 'A256GCM'], encryption_required: false };
        const meta = {
            credential_request_encryption: { jwks: { keys: [key] }, ...both, ...more.request },
            credential_response_encryption: { alg_values_supported: ['ECDH-ES'], ...both, ...more.response },
        } as unknown as CredentialIssuerMetadata;
        return { meta, issuerKey: pair.privateKey };
    };
    type Asked = { credential_configuration_id: string; credential_response_encryption: { jwk: JWK; enc: string } };
    const ask = (meta: CredentialIssuerMetadata) =>
        requestCredential('https://issuer.test/credential', 'at', 'DPoP', 'pid', 'the-jwt', { encryption: credentialEncryption(meta) });
    const issuerAnswers = (issuerKey: CryptoKey, answer: (asked: Asked) => Promise<string>) => {
        const seen: { type: string; asked: Asked }[] = [];
        vi.spyOn(globalThis, 'fetch').mockImplementation(async (_, init) => {
            const { plaintext, protectedHeader } = await compactDecrypt(init!.body as string, issuerKey);
            expect(protectedHeader).toMatchObject({ alg: 'ECDH-ES', enc: 'A256GCM', kid: 'k1' });
            const asked = JSON.parse(new TextDecoder().decode(plaintext)) as Asked;
            seen.push({ type: (init!.headers as Record<string, string>)['Content-Type'], asked });
            return new Response(await answer(asked));
        });
        return seen;
    };
    const encrypted = async (jwk: JWK, enc: string) => new CompactEncrypt(Uint8Array.from(new TextEncoder().encode('{"credentials":[{"credential":"c"}]}')))
        .setProtectedHeader({ alg: 'ECDH-ES', enc }).encrypt(await importJWK(jwk, 'ECDH-ES'));

    it('encrypts both, with a new key for each answer', async () => {
        const { meta, issuerKey } = await offers();
        const seen = issuerAnswers(issuerKey, a => encrypted(a.credential_response_encryption.jwk, a.credential_response_encryption.enc));
        await expect(ask(meta)).resolves.toEqual({ credentials: [{ credential: 'c' }] });
        await ask(meta);
        expect(seen[0].type).toBe('application/jwt');
        const [first, second] = seen.map(s => s.asked.credential_response_encryption);
        expect(first.enc).toBe('A256GCM');
        expect(first.jwk.d).toBeUndefined();
        expect(first.jwk.x).not.toBe(second.jwk.x);
    });

    it.each<[string, (a: Asked) => Promise<string>]>([
        ['in the clear', async () => '{"credentials":[]}'],
        ['with another encryption', a => encrypted(a.credential_response_encryption.jwk, 'A128GCM')],
    ])('refuses an answer %s', async (_, answer) => {
        const { meta, issuerKey } = await offers();
        issuerAnswers(issuerKey, answer);
        await expect(ask(meta)).rejects.toThrow('not well encrypted');
    });

    it('does not ask for an encrypted answer when it cannot encrypt the request', async () => {
        const { meta } = await offers({ request: { enc_values_supported: ['A128CBC-HS256'] } });
        expect(credentialEncryption(meta)).toBeNull();
        expect(credentialEncryption({} as CredentialIssuerMetadata)).toBeNull();
    });

    it('stops when the issuer requires what the wallet does not have', async () => {
        const request = await offers({ request: { jwks: { keys: [] }, encryption_required: true } });
        const response = await offers({ response: { enc_values_supported: ['A128CBC-HS256'], encryption_required: true } });
        expect(() => credentialEncryption(request.meta)).toThrow('encryption that the wallet does not have');
        expect(() => credentialEncryption(response.meta)).toThrow('encryption that the wallet does not have');
    });
});
