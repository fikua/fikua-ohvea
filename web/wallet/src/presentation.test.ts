import { describe, it, expect, vi, beforeEach } from 'vitest';
import { base64urlEncodeJson, base64urlDecodeJson } from './utils';

// Build a minimal SD-JWT for testing
function buildTestSdJwt(disclosures: Array<[string, string, unknown]>): string {
    const header = { alg: 'ES256', typ: 'dc+sd-jwt' };
    const payload = {
        iss: 'https://issuer.example.com',
        iat: 1700000000,
        exp: 1700086400,
        vct: 'eu.europa.ec.eudi.pid.1',
        _sd_alg: 'sha-256',
        _sd: ['hash1', 'hash2', 'hash3'],
        cnf: { jwk: { kty: 'EC', crv: 'P-256', x: 'test-x', y: 'test-y' } },
    };

    const headerB64 = base64urlEncodeJson(header);
    const payloadB64 = base64urlEncodeJson(payload);
    const jwt = `${headerB64}.${payloadB64}.fakesig`;

    const disclosureParts = disclosures.map(d => base64urlEncodeJson(d));
    return jwt + '~' + disclosureParts.join('~') + '~';
}

// The disclosures of a test SD-JWT with these names.
const named = (sdJwt: string, ...names: string[]) => sdJwt.split('~').slice(1, -1)
    .filter(d => names.includes((base64urlDecodeJson(d) as unknown as string[])[1]));

// The presentation, signed with the key of the credential.
async function present(credential: { rawSdJwt: string; holderKey: CryptoKeyPair }, disclosures: string[], nonce: string, audience: string) {
    const { prepareVpToken } = await import('./protocol');
    const { signAll } = await import('./provider');
    const { data, finish } = await prepareVpToken(credential, disclosures, nonce, audience);
    return finish((await signAll([{ key: credential.holderKey, data }]))[0]);
}

describe('the presentation of an SD-JWT', () => {
    beforeEach(() => {
        vi.resetModules();
    });

    it('produces SD-JWT with KB-JWT in correct format', async () => {
        // Generate a real key pair for signing
        const keyPair = await crypto.subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-256' },
            false,
            ['sign', 'verify'],
        );

        const sdJwt = buildTestSdJwt([
            ['salt1', 'given_name', 'Oriol'],
            ['salt2', 'family_name', 'Canadés'],
            ['salt3', 'birth_date', '1992-01-01'],
        ]);

        const credential = {
            id: 'test-id',
            rawSdJwt: sdJwt,
            format: 'dc+sd-jwt',
            issuer: 'https://issuer.example.com',
            issuerName: 'Test Issuer',
            credentialConfigId: 'pid',
            vct: 'eu.europa.ec.eudi.pid.1',
            claims: { given_name: 'Oriol', family_name: 'Canadés', birth_date: '1992-01-01' },
            metadata: { alg: 'ES256', issuedAt: null, expiresAt: null },
            holderKey: keyPair,
            issuedAt: Date.now(),
        };

        const vpToken = await present(
            credential, named(sdJwt, 'given_name', 'family_name'), 'test-nonce', 'verifier.example.com',
        );

        // VP Token format: issuer-jwt~disc1~disc2~kb-jwt
        const parts = vpToken.split('~');
        expect(parts.length).toBeGreaterThanOrEqual(4); // issuer-jwt, disc1, disc2, kb-jwt

        // First part is the issuer JWT (3 dot-separated segments)
        expect(parts[0].split('.')).toHaveLength(3);

        // Last part is the KB-JWT (also 3 dot-separated segments)
        const kbJwt = parts[parts.length - 1];
        expect(kbJwt.split('.')).toHaveLength(3);

        // KB-JWT header should have typ: kb+jwt
        const kbHeader = base64urlDecodeJson(kbJwt.split('.')[0]);
        expect(kbHeader.typ).toBe('kb+jwt');
        expect(kbHeader.alg).toBe('ES256');

        // KB-JWT payload should have aud, nonce, sd_hash
        const kbPayload = base64urlDecodeJson(kbJwt.split('.')[1]);
        expect(kbPayload.aud).toBe('verifier.example.com');
        expect(kbPayload.nonce).toBe('test-nonce');
        expect(kbPayload.sd_hash).toBeDefined();
        expect(typeof kbPayload.sd_hash).toBe('string');
        expect(kbPayload.iat).toBeDefined();
    });

    it('only includes requested disclosures in VP Token', async () => {
        const keyPair = await crypto.subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-256' },
            false,
            ['sign', 'verify'],
        );

        const sdJwt = buildTestSdJwt([
            ['salt1', 'given_name', 'Oriol'],
            ['salt2', 'family_name', 'Canadés'],
            ['salt3', 'birth_date', '1992-01-01'],
        ]);

        const credential = {
            id: 'test-id',
            rawSdJwt: sdJwt,
            format: 'dc+sd-jwt',
            issuer: 'https://issuer.example.com',
            issuerName: 'Test Issuer',
            credentialConfigId: 'pid',
            vct: 'eu.europa.ec.eudi.pid.1',
            claims: { given_name: 'Oriol', family_name: 'Canadés', birth_date: '1992-01-01' },
            metadata: { alg: 'ES256', issuedAt: null, expiresAt: null },
            holderKey: keyPair,
            issuedAt: Date.now(),
        };


        // Request only given_name
        const vpToken = await present(
            credential, named(sdJwt, 'given_name'), 'nonce', 'verifier.example.com',
        );

        // Should have: issuer-jwt ~ given_name_disc ~ kb-jwt
        const parts = vpToken.split('~').filter(p => p.length > 0);
        expect(parts).toHaveLength(3); // issuer-jwt, 1 disclosure, kb-jwt

        // The middle part should be the given_name disclosure
        const disc = base64urlDecodeJson(parts[1]) as unknown[];
        expect(disc[1]).toBe('given_name');
        expect(disc[2]).toBe('Oriol');
    });

    it('produces issuer-jwt~kb-jwt (no double tilde) when no claims requested', async () => {
        const keyPair = await crypto.subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'],
        );
        const sdJwt = buildTestSdJwt([
            ['salt1', 'given_name', 'Oriol'],
            ['salt2', 'family_name', 'Canadés'],
        ]);
        const credential = {
            id: 'test-id', rawSdJwt: sdJwt, format: 'dc+sd-jwt',
            issuer: 'https://issuer.example.com', issuerName: 'Test Issuer',
            credentialConfigId: 'pid', vct: 'eu.europa.ec.eudi.pid.1',
            claims: { given_name: 'Oriol', family_name: 'Canadés' },
            metadata: { alg: 'ES256', issuedAt: null, expiresAt: null },
            holderKey: keyPair, issuedAt: Date.now(),
        };

        // No requested claims → zero disclosures.
        const vpToken = await present(credential, [], 'nonce', 'verifier.example.com');

        expect(vpToken).not.toContain('~~'); // must NOT have an empty disclosure segment
        // Shape is exactly issuer-jwt ~ kb-jwt (one tilde, two segments).
        const parts = vpToken.split('~');
        expect(parts).toHaveLength(2);
        expect(parts[0].split('.')).toHaveLength(3); // issuer JWT
        expect(parts[1].split('.')).toHaveLength(3); // KB-JWT
    });
});

describe('submitPresentation', () => {
    beforeEach(() => {
        vi.restoreAllMocks();
    });

    it('direct_post.jwt encrypts an Authorization Response the verifier can decrypt', async () => {
        const { generateKeyPair, exportJWK, compactDecrypt } = await import('jose');
        const { publicKey, privateKey } = await generateKeyPair('ECDH-ES', { extractable: true });
        const publicJwk = await exportJWK(publicKey);
        publicJwk.kid = 'verifier-enc-1';
        publicJwk.use = 'enc';

        const fetchMock = vi.fn().mockResolvedValue(new Response('{}', { status: 200 }));
        vi.stubGlobal('fetch', fetchMock);

        const { submitPresentation } = await import('./protocol');
        await submitPresentation({
            response_type: 'vp_token', client_id: 'verifier', response_mode: 'direct_post.jwt',
            response_uri: 'https://verifier.test/response', nonce: 'n', state: 'st-123',
            client_metadata: {
                encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'],
                jwks: { keys: [publicJwk] },
            },
        }, { pid: ['theVpToken~kb'] });

        const [, init] = fetchMock.mock.calls[0];
        const body = new URLSearchParams(init.body as string);
        const jwe = body.get('response');
        expect(jwe).toBeTruthy();
        expect(body.get('vp_token')).toBeNull();

        // The verifier decrypts the JWE and recovers the DCQL-keyed vp_token + state.
        const { plaintext, protectedHeader } = await compactDecrypt(jwe as string, privateKey);
        expect(protectedHeader.alg).toBe('ECDH-ES');
        expect(protectedHeader.enc).toBe('A256GCM');
        const decoded = JSON.parse(new TextDecoder().decode(plaintext));
        expect(decoded.vp_token).toEqual({ pid: ['theVpToken~kb'] });
        expect(decoded.state).toBe('st-123');
    });
});
