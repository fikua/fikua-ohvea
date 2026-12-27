import { readFileSync } from 'node:fs';
import 'reflect-metadata';
import {
    BasicConstraintsExtension, CRLDistributionPointsExtension, Extension, KeyUsageFlags, KeyUsagesExtension,
    SubjectAlternativeNameExtension, X509Certificate, X509CertificateGenerator, X509CrlGenerator,
} from '@peculiar/x509';
import { CompactSign } from 'jose';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fetchRequestObject } from './protocol';
import {
    checkIssuerAccess, checkVerifier, findIssuer, forgetTrustedList, NotListedError, UnknownListError, UntrustedVerifierError,
} from './trust';
import { concat, hasValidSct, withoutScts } from './sct';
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
        expect(await check([rp.cert])).toMatchObject({ name: 'Some Shop', organization: 'Some Company' });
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

describe('what the certificate of a service says', async () => {
    const CRL = 'http://pki.test/ca.crl';
    const crl = async (by: Party, revoked: X509Certificate[] = [], nextUpdate = 1) => (await X509CrlGenerator.create({
        issuer: by.cert.subject, thisUpdate: new Date(NOW.getTime() - DAY), nextUpdate: new Date(NOW.getTime() + nextUpdate * DAY),
        entries: revoked.map(c => ({ serialNumber: c.serialNumber, revocationDate: NOW })), signingAlgorithm: ALG, signingKey: by.keys.privateKey,
    })).rawData;
    const service = new SubjectAlternativeNameExtension([
        { type: 'dns', value: 'issuer.test' }, { type: 'url', value: 'https://registrar.test/wrp/VATES-1/services/web%20shop' },
    ]);
    const leaf = await certify('CN=Shop, O=Shop S.L., 2.5.4.97=VATES-1, C=ES', ca, false, { extra: [new CRLDistributionPointsExtension([CRL]), service] });
    const network = async (answer: () => Promise<ArrayBuffer>) => {
        const list = await signedList(signer, [ca.cert]);
        const asked: string[] = [];
        vi.stubGlobal('fetch', async (url: string) => {
            asked.push(url);
            return new Response(url.endsWith('.crl') ? await answer() : list);
        });
        return asked;
    };

    it('names its entry in the register', async () => {
        const asked = await network(() => crl(ca));
        await expect(check([leaf.cert])).resolves.toEqual({
            name: 'Shop', organization: 'Shop S.L.', identifier: 'VATES-1', country: 'ES', service: 'web shop', warnings: [],
        });
        expect(asked).toContain('https://pki.test/ca.crl');
    });

    it('is refused when the CA revoked it', async () => {
        await network(() => crl(ca, [leaf.cert]));
        await expect(check([leaf.cert])).rejects.toThrow('revoked');
    });

    it.each<[string, () => Promise<ArrayBuffer>]>([
        ['is not available', async () => { throw new Error('network'); }],
        ['is of somebody else', async () => crl(await certify('CN=Access CA', null, true))],
        ['is out of date', () => crl(ca, [], -0.5)],
    ])('gives a warning when the list of revoked certificates %s', async (_, answer) => {
        await network(answer);
        expect((await check([leaf.cert])).warnings).toEqual(['The wallet could not check that the certificate of this service is still valid.']);
    });

    it('is of the issuer only when it names its host', async () => {
        await network(() => crl(ca));
        const ask = (url: string) => checkIssuerAccess([b64(leaf.cert)], url, NOW, signer.cert.toString('pem'));
        await expect(ask('https://issuer.test/tenant')).resolves.toMatchObject({ identifier: 'VATES-1' });
        await expect(ask('https://other.test')).rejects.toThrow('not of this issuer');
    });
});

describe('the proof of the transparency log (RFC 6962)', async () => {
    const SCT = '1.3.6.1.4.1.11129.2.4.2';
    const u = (n: number, size: number) => new Uint8Array(Array.from({ length: size }, (_, i) => Math.floor(n / 256 ** (size - 1 - i)) % 256));
    const log = await crypto.subtle.generateKey(ALG, true, ['sign', 'verify']);
    const spki = new Uint8Array(await crypto.subtle.exportKey('spki', log.publicKey));
    const key = Buffer.from(spki).toString('base64');
    const digest = async (b: BufferSource) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));
    const derInt = (b: Uint8Array) => {
        let v = b; while (v.length > 1 && v[0] === 0) v = v.slice(1);
        if (v[0] & 0x80) v = concat(new Uint8Array(1), v);
        return concat(new Uint8Array([2, v.length]), v);
    };
    async function logged(at: number, by = log): Promise<X509Certificate> {
        const make = (extra: Extension[]) => X509CertificateGenerator.create({
            subject: 'CN=Shop', issuer: ca.cert.subject, serialNumber: '0102', notBefore: new Date(NOW.getTime() - DAY), notAfter: new Date(NOW.getTime() + DAY),
            signingAlgorithm: ALG, publicKey: rp.keys.publicKey, signingKey: ca.keys.privateKey,
            extensions: [new BasicConstraintsExtension(false, undefined, true), new KeyUsagesExtension(KeyUsageFlags.digitalSignature, true), ...extra],
        });
        const tbs = withoutScts(new Uint8Array((await make([])).rawData));
        const signed = concat(new Uint8Array([0, 0]), u(at, 8), new Uint8Array([0, 1]), await digest(ca.cert.publicKey.rawData), u(tbs.length, 3), tbs, u(0, 2));
        const raw = new Uint8Array(await crypto.subtle.sign(ALG, by.privateKey, signed as Uint8Array<ArrayBuffer>));
        const parts = concat(derInt(raw.slice(0, 32)), derInt(raw.slice(32)));
        const signature = concat(new Uint8Array([0x30, parts.length]), parts);
        const sct = concat(new Uint8Array(1), await digest(spki), u(at, 8), u(0, 2), new Uint8Array([4, 3]), u(signature.length, 2), signature);
        const list = concat(u(sct.length + 2, 2), u(sct.length, 2), sct);
        const value = concat(new Uint8Array(list.length < 128 ? [4, list.length] : [4, 0x81, list.length]), list);
        return make([new Extension(SCT, false, value as Uint8Array<ArrayBuffer>)]);
    }

    it('is taken from a known log, for this certificate and not from the future', async () => {
        const good = await logged(NOW.getTime() - 1000);
        await expect(hasValidSct(good, ca.cert, [key], NOW)).resolves.toBe(true);
        await expect(hasValidSct(good, signer.cert, [key], NOW)).resolves.toBe(false);
        await expect(hasValidSct(await logged(NOW.getTime() + DAY), ca.cert, [key], NOW)).resolves.toBe(false);
        const other = await crypto.subtle.generateKey(ALG, true, ['sign', 'verify']);
        await expect(hasValidSct(await logged(NOW.getTime() - 1000, other), ca.cert, [key], NOW)).resolves.toBe(false);
        await expect(hasValidSct(rp.cert, ca.cert, [key], NOW)).resolves.toBe(false);
    });
});

describe('the signer of a credential', async () => {
    const LIST = 'https://trust.test/pid';
    const provider = await certify('CN=PID CA', null, true);
    const leaf = await certify('CN=PID signer', provider, false);
    const ask = (type: string, c = leaf.cert) => findIssuer(type, [b64(c)], NOW, signer.cert.toString('pem'));

    beforeEach(async () => {
        const list = await signedList(signer, [provider.cert]);
        const scheme = (type: string, ...lists: [string, boolean][]) => ({ scheme: {
            schemas: [{ typeIdentifier: type }], trustedAuthorities: lists.map(([value, isLoTE]) => ({ frameworkType: 'etsi_tl', value, isLoTE })),
        } });
        const catalogue = JSON.stringify([scheme('pid', [LIST, true]), scheme('degree', ['https://trust.test/qualified', false]), scheme('none')]);
        vi.stubGlobal('fetch', async (url: string) => new Response(url === LIST ? list : catalogue));
    });

    it('has to be in the list that the catalogue names for its type', async () => {
        await expect(ask('pid')).resolves.toBe('');
        await expect(ask('pid', (await certify('CN=X', ca, false)).cert)).rejects.toBeInstanceOf(NotListedError);
        await expect(ask('none')).rejects.toBeInstanceOf(NotListedError);
        await expect(ask('unknown')).rejects.toBeInstanceOf(NotListedError);
    });

    it('cannot be checked against a list of qualified providers', async () => {
        await expect(ask('degree')).rejects.toBeInstanceOf(UnknownListError);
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
