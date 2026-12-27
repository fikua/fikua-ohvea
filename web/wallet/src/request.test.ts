import { CompactSign, exportJWK, generateKeyPair, type JWK } from 'jose';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { fetchRequestObject, responseEncryption } from './protocol';
import type { Oid4vpAuthorizationRequest } from './types';

// The certificate and the trusted list have their own tests (trust.test.ts).
vi.mock('./trust', async original => ({ ...await original<object>(), checkVerifier: async () => ({ name: 'RP', organization: 'RP' }) }));
vi.mock('jose', async original => ({ ...await original<object>(), importX509: async () => verifyKey }));
let signer: CryptoKey;
let verifyKey: CryptoKey;
let key: JWK;

beforeAll(async () => {
    const pair = await generateKeyPair('ES256');
    signer = pair.privateKey;
    verifyKey = pair.publicKey;
    key = { ...await exportJWK((await generateKeyPair('ECDH-ES', { extractable: true })).publicKey), kid: 'enc-1', use: 'enc', alg: 'ECDH-ES' };
});

const metadata = (more = {}) => ({ jwks: { keys: [key] }, encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'], ...more });
const request = (more = {}) => ({
    response_type: 'vp_token', response_mode: 'direct_post.jwt', client_id: 'x509_hash:a', nonce: 'n',
    response_uri: 'https://verifier.test/response', client_metadata: metadata(), ...more,
} as unknown as Oid4vpAuthorizationRequest);

async function open(claims: object) {
    const jws = await new CompactSign(Uint8Array.from(new TextEncoder().encode(JSON.stringify(claims))))
        .setProtectedHeader({ alg: 'ES256', typ: 'oauth-authz-req+jwt', x5c: ['AAAA'] }).sign(signer);
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(jws)));
    return fetchRequestObject('https://verifier.test/request');
}

describe('a request for an answer that is not encrypted (#103)', () => {
    it('takes the request that asks for it encrypted', async () => {
        await expect(open(request())).resolves.toMatchObject({ verifier: { name: 'RP' } });
    });

    it.each([
        ['direct_post', () => ({ response_mode: 'direct_post' })],
        ['no response_mode', () => ({ response_mode: undefined })],
        ['no key', () => ({ client_metadata: metadata({ jwks: { keys: [] } }) })],
        ['no metadata', () => ({ client_metadata: undefined })],
        ['only an encryption that HAIP does not have', () => ({ client_metadata: metadata({ encrypted_response_enc_values_supported: ['A128CBC-HS256'] }) })],
    ])('refuses it before the person is asked: %s', async (_name, change) => {
        await expect(open(request(change()))).rejects.toThrow('does not ask for an encrypted answer');
    });
});

describe('responseEncryption', () => {
    const enc = (values: unknown) => responseEncryption(request({ client_metadata: metadata({ encrypted_response_enc_values_supported: values }) }))?.enc;

    it('takes the best encryption that the verifier admits', () => {
        expect(enc(['A128GCM', 'A256GCM'])).toBe('A256GCM');
        expect(enc(['A128GCM'])).toBe('A128GCM');
        expect(enc(undefined)).toBe('A128GCM');
        expect(enc('A256GCM')).toBeUndefined();
    });

    it('does not take a key for signatures, of another curve or of another algorithm', () => {
        const others = [{ ...key, use: 'sig' }, { ...key, crv: 'P-384' }, { ...key, alg: 'ECDH-ES+A256KW' }, { kty: 'RSA' }];
        const withKeys = (keys: unknown[]) => responseEncryption(request({ client_metadata: metadata({ jwks: { keys } }) }));
        expect(withKeys(others)).toBeNull();
        expect(withKeys([...others, key])?.key).toEqual(key);
    });
});
