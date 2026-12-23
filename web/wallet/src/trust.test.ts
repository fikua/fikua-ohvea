import { readFileSync } from 'node:fs';
import 'reflect-metadata';
import {
    BasicConstraintsExtension, Extension, KeyUsageFlags, KeyUsagesExtension, X509Certificate,
    X509CertificateGenerator,
} from '@peculiar/x509';
import { CompactSign } from 'jose';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fetchRequestObject } from './protocol';
import { checkVerifier, forgetTrustedList, UntrustedVerifierError } from './trust';
import { LIST_SIGNER_PEM } from './list-signer';

const ALG = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
const DAY = 24 * 60 * 60 * 1000;
const NOW = new Date();

interface Party { cert: X509Certificate; keys: CryptoKeyPair }
interface CertOptions { from?: number; to?: number; usage?: number; pathLength?: number; extra?: Extension[] }

async function certify(subject: string, issuer: Party | null, ca: boolean, o: CertOptions = {}): Promise<Party> {
    const keys = await crypto.subtle.generateKey(ALG, true, ['sign', 'verify']);
    const cert = await X509CertificateGenerator.create({
        subject, issuer: issuer?.cert.subject ?? subject,
        notBefore: new Date(NOW.getTime() + (o.from ?? -1) * DAY),
        notAfter: new Date(NOW.getTime() + (o.to ?? 1) * DAY),
        signingAlgorithm: ALG, publicKey: keys.publicKey,
        signingKey: (issuer?.keys ?? keys).privateKey,
        extensions: [
            new BasicConstraintsExtension(ca, o.pathLength, true),
            new KeyUsagesExtension(o.usage ?? (ca ? KeyUsageFlags.keyCertSign : KeyUsageFlags.digitalSignature), true),
            ...(o.extra ?? []),
        ],
    });
    return { cert, keys };
}

const b64 = (c: X509Certificate) => c.toString('base64');
const encode = (o: unknown) => Uint8Array.from(new TextEncoder().encode(JSON.stringify(o)));

async function x509Hash(c: X509Certificate): Promise<string> {
    const hash = await crypto.subtle.digest('SHA-256', c.rawData);
    return 'x509_hash:' + Buffer.from(hash).toString('base64url');
}

async function signedList(signer: Party, anchors: X509Certificate[], nextUpdate = NOW.getTime() + DAY, type = 'Issuance') {
    return new CompactSign(encode({
        LoTE: {
            ListAndSchemeInformation: { NextUpdate: new Date(nextUpdate).toISOString() },
            TrustedEntitiesList: [{
                TrustedEntityServices: anchors.map(c => ({
                    ServiceInformation: {
                        ServiceTypeIdentifier: 'http://uri.etsi.org/19602/SvcType/WRPAC/' + type,
                        ServiceDigitalIdentity: { X509Certificates: [{ val: b64(c) }] },
                    },
                })),
            }],
        },
    })).setProtectedHeader({ alg: 'ES256' }).sign(signer.keys.privateKey);
}

const signer = await certify('CN=List signer', null, false);
const ca = await certify('CN=Access CA', null, true, { pathLength: 0 });
const rp = await certify('O=Some Company, CN=Some Shop', ca, false);

const serve = (...bodies: string[]) => {
    const f = vi.fn();
    bodies.forEach(b => f.mockResolvedValueOnce(new Response(b)));
    vi.stubGlobal('fetch', f);
    return f;
};
const check = async (chain: X509Certificate[], clientId?: string) =>
    checkVerifier(chain.map(b64), clientId ?? await x509Hash(chain[0]), NOW, signer.cert.toString('pem'));

beforeEach(() => { vi.restoreAllMocks(); forgetTrustedList(); });

describe('checkVerifier', () => {
    it('names a relying party of a CA of the list, and keeps the list', async () => {
        const f = serve(await signedList(signer, [ca.cert]));
        expect(await check([rp.cert])).toEqual({ name: 'Some Shop', organization: 'Some Company' });
        await check([rp.cert]);
        expect(f).toHaveBeenCalledTimes(1);
    });

    it('accepts an intermediate CA, unless the CA of the list forbids it', async () => {
        const root = await certify('CN=Root', null, true);
        const middle = await certify('CN=Middle', root, true);
        const leaf = await certify('CN=Leaf', middle, false);
        serve(await signedList(signer, [root.cert]));
        expect((await check([leaf.cert, middle.cert])).name).toBe('Leaf');

        const under = await certify('CN=Under', ca, true);
        const deep = await certify('CN=Deep', under, false);
        forgetTrustedList();
        serve(await signedList(signer, [ca.cert]));
        await expect(check([deep.cert, under.cert])).rejects.toThrow('No CA of the trusted list');
    });

    it.each<[string, () => Promise<X509Certificate[]>]>([
        ['of a CA that is not in the list', async () => {
            const other = await certify('CN=Other CA', null, true);
            return [(await certify('CN=X', other, false)).cert, other.cert];
        }],
        ['of a CA with the name of one in the list', async () =>
            [(await certify('CN=X', await certify('CN=Access CA', null, true), false)).cert]],
        ['issued by another relying party', async () => [(await certify('CN=X', rp, false)).cert, rp.cert]],
        ['that expired', async () => [(await certify('CN=X', ca, false, { from: -3, to: -2 })).cert]],
        ['with an unknown critical extension', async () =>
            [(await certify('CN=X', ca, false, { extra: [new Extension('1.2.3.4', true, new Uint8Array([5, 0]).buffer)] })).cert]],
    ])('refuses a certificate %s', async (_, chain) => {
        serve(await signedList(signer, [ca.cert]));
        await expect(check(await chain())).rejects.toThrow('No CA of the trusted list');
    });

    it('refuses a certificate that is not the one of client_id, not for signatures, or malformed', async () => {
        serve(await signedList(signer, [ca.cert]));
        await expect(check([rp.cert], await x509Hash(ca.cert))).rejects.toThrow('client_id');
        const encipher = await certify('CN=X', ca, false, { usage: KeyUsageFlags.keyEncipherment });
        await expect(check([encipher.cert])).rejects.toThrow('not for signatures');
        await expect(checkVerifier(['AAAA'], 'x509_hash:x')).rejects.toThrow('malformed');
    });

    it('refuses everybody without a valid list', async () => {
        const mallory = await certify('CN=List signer', null, false);
        const lists = [await signedList(mallory, [ca.cert]), await signedList(signer, [ca.cert], NOW.getTime() - 1)];
        for (const list of lists) {
            serve(list);
            await expect(check([rp.cert])).rejects.toThrow('not available');
        }
        vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('', { status: 503 })));
        await expect(check([rp.cert])).rejects.toThrow('HTTP 503');
    });

    it('does not take the CA of a revocation service', async () => {
        serve(await signedList(signer, [ca.cert], undefined, 'Revocation'));
        await expect(check([rp.cert])).rejects.toBeInstanceOf(UntrustedVerifierError);
    });
});

it('has the same list signer as the Go services', () => {
    expect(LIST_SIGNER_PEM).toBe(readFileSync('../../internal/trust/list-signer.pem', 'utf8'));
});

describe('fetchRequestObject', () => {
    const URL_ = 'https://verifier.test/request/1';
    const request = async (claims = {}) => ({
        response_type: 'vp_token', response_uri: 'https://verifier.test/response', nonce: 'n',
        client_id: await x509Hash(rp.cert), ...claims,
    });
    const jar = async (claims: unknown, key = rp.keys.privateKey, typ = 'oauth-authz-req+jwt') =>
        new CompactSign(encode(claims)).setProtectedHeader({ alg: 'ES256', typ, x5c: [b64(rp.cert)] }).sign(key);

    it('refuses a request that is not signed with an access certificate', async () => {
        const claims = await request();
        for (const body of [JSON.stringify(claims), await jar(claims, ca.keys.privateKey), await jar(claims, undefined, 'JWT')]) {
            serve(body);
            await expect(fetchRequestObject(URL_)).rejects.toThrow('is not signed');
        }
    });

    it('refuses a request of a relying party that the list does not cover', async () => {
        // The list is not of the built-in signer.
        serve(await jar(await request()), await signedList(signer, [ca.cert]));
        await expect(fetchRequestObject(URL_)).rejects.toBeInstanceOf(UntrustedVerifierError);
    });

    it('fails when the verifier does not answer', async () => {
        vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('', { status: 404 })));
        await expect(fetchRequestObject(URL_)).rejects.toThrow('404');
    });
});
