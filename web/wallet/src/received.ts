// The checks on a credential before the wallet stores it: the issuer signed it,
// nothing in it is changed, and it is bound to the key of this wallet (ARF 3.0,
// ISSU_06, ISSU_07 and ISSU_11b). Whether the issuer is in a trusted list is
// not checked here (#60).
import 'reflect-metadata'; // @peculiar/x509 needs it before its own import
import { X509Certificate } from '@peculiar/x509';
import { compactVerify } from 'jose';
import { Tag } from 'cbor-x';
import { cborDecode, cborEncode } from './mdocPresentation';
import { sha256 } from './crypto';
import type { Msg } from './i18n';
import { base64urlDecode, base64urlDecodeJson, base64urlEncode } from './utils';

const ES256 = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };

/** Throws, with a text for the person, when the credential must not be stored. */
export async function checkReceived(raw: string, format: string, holder: JsonWebKey, now = new Date()): Promise<void> {
    const problem = (msg: Msg) => new Error(msg);
    let key: { x?: unknown; y?: unknown } | undefined;
    let until: number | undefined;
    try {
        ({ key, until } = format === 'mso_mdoc' ? await verifyMdoc(raw, now) : await verifySdJwt(raw, now));
    } catch (e) {
        console.warn('Credential refused:', e);
        throw problem('The signature of the credential is not correct. It was not stored.');
    }
    if (!key?.x || key.x !== holder.x || key.y !== holder.y) {
        throw problem('The credential is not for this wallet. It was not stored.');
    }
    if (until !== undefined && until <= now.getTime()) throw problem('The credential has already expired. It was not stored.');
}

/** The key of a certificate that is valid now. */
export async function certificateKey(der: Uint8Array<ArrayBuffer> | string, now: Date): Promise<CryptoKey> {
    const cert = new X509Certificate(der);
    if (now < cert.notBefore || now > cert.notAfter) throw new Error('the certificate of the signer is not valid now');
    return cert.publicKey.export(ES256, ['verify']);
}

/** The payload of a JWS signed with the certificate that it brings in x5c. */
export async function verifyWithX5c(jws: string, typ: string[], now: Date): Promise<Record<string, unknown>> {
    const { x5c } = base64urlDecodeJson(jws.split('.')[0]) as { x5c?: string[] };
    if (!x5c?.length) throw new Error('no x5c');
    const { payload, protectedHeader } = await compactVerify(jws, await certificateKey(x5c[0], now), { algorithms: ['ES256'] });
    if (!typ.includes(protectedHeader.typ ?? '')) throw new Error('wrong typ: ' + protectedHeader.typ);
    return JSON.parse(new TextDecoder().decode(payload)) as Record<string, unknown>;
}

async function verifySdJwt(raw: string, now: Date) {
    const [jws, ...rest] = raw.split('~');
    const payload = await verifyWithX5c(jws, ['dc+sd-jwt', 'vc+sd-jwt'], now);
    if ((payload._sd_alg ?? 'sha-256') !== 'sha-256') throw new Error('unknown _sd_alg');
    // Every disclosure must have its digest in the credential, or in another
    // disclosure: one that nobody points to is not of the issuer (RFC 9901 §7.1).
    const disclosures = rest.filter(d => d.length > 0);
    const digests = new Set([payload, ...disclosures.map(d => base64urlDecodeJson(d))].flatMap(digestsIn));
    for (const d of disclosures) {
        if (!digests.has(base64urlEncode(await sha256(d)))) throw new Error('a disclosure is not of this credential');
    }
    return {
        key: (payload.cnf as { jwk?: JsonWebKey } | undefined)?.jwk,
        until: typeof payload.exp === 'number' ? payload.exp * 1000 : undefined,
    };
}

function digestsIn(value: unknown): string[] {
    if (typeof value !== 'object' || value === null) return [];
    return Object.entries(value).flatMap(([name, v]) => {
        if (name === '_sd' && Array.isArray(v)) return v as string[];
        if (name === '...' && typeof v === 'string') return [v];
        return digestsIn(v);
    });
}

type CborMap = Map<unknown, unknown>;

async function verifyMdoc(raw: string, now: Date) {
    const issuerSigned = cborDecode(base64urlDecode(raw)) as CborMap;
    const [protectedHeader, unprotected, payload, signature] = issuerSigned.get('issuerAuth') as
        [Uint8Array, CborMap, Uint8Array, Uint8Array];
    const alg = (cborDecode(protectedHeader) as CborMap).get(1);
    if (alg !== -7 && alg !== -9) throw new Error('unknown COSE algorithm: ' + alg);
    const x5chain = unprotected.get(33);
    const key = await certificateKey(new Uint8Array((Array.isArray(x5chain) ? x5chain[0] : x5chain) as Uint8Array), now);
    const signed = cborEncode(['Signature1', bytes(protectedHeader), new Uint8Array(0), bytes(payload)]);
    if (!await crypto.subtle.verify(ES256, key, bytes(signature), bytes(signed))) throw new Error('wrong signature');

    const mso = cborDecode((cborDecode(payload) as Tag).value as Uint8Array) as CborMap;
    if (mso.get('digestAlgorithm') !== 'SHA-256') throw new Error('unknown digestAlgorithm');
    const valueDigests = mso.get('valueDigests') as Map<string, CborMap>;
    for (const [namespace, items] of issuerSigned.get('nameSpaces') as Map<string, Tag[]>) {
        for (const item of items) {
            const id = (cborDecode(item.value as Uint8Array) as CborMap).get('digestID');
            const expected = valueDigests.get(namespace)?.get(id) as Uint8Array | undefined;
            const actual = await sha256(cborEncode(new Tag(bytes(item.value as Uint8Array), 24)));
            if (!expected || base64urlEncode(expected) !== base64urlEncode(actual)) throw new Error('a changed element');
        }
    }
    const device = (mso.get('deviceKeyInfo') as CborMap).get('deviceKey') as CborMap;
    const coordinate = (label: number) => base64urlEncode(device.get(label) as Uint8Array);
    const until = (mso.get('validityInfo') as CborMap).get('validUntil');
    return { key: { x: coordinate(-2), y: coordinate(-3) }, until: instant(until) };
}

/** cbor-x gives a Date for a date tag, and a Tag or a string for the rest. */
function instant(value: unknown): number {
    const ms = value instanceof Date ? value.getTime() : Date.parse(String(value instanceof Tag ? value.value : value));
    if (Number.isNaN(ms)) throw new Error('no validUntil');
    return ms;
}

const bytes = (b: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(b);
