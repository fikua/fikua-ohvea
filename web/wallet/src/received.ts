// The checks on a credential before the wallet stores it: the issuer signed it,
// nothing in it is changed, and it is bound to the key of this wallet (ARF 3.0,
// ISSU_06, ISSU_07 and ISSU_11b). trust.ts says whether the issuer is in a
// trusted list. That the signer of its status list is that issuer is not checked.
import 'reflect-metadata'; // @peculiar/x509 needs it before its own import
import { X509Certificate } from '@peculiar/x509';
import { compactVerify } from 'jose';
import { Tag } from 'cbor-x';
import { cborDecode, cborEncode } from './mdocPresentation';
import { sha256 } from './crypto';
import type { Msg } from './i18n';
import { base64urlDecode, base64urlDecodeJson, base64urlEncode } from './utils';

const ES256 = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };

/** How late the clock of this device can be. */
const CLOCK_MS = 5 * 60 * 1000;

/** Which of the keys of the wallet a credential is for, and the certificates that signed it, leaf first. */
export interface Accepted { key: number; chain: (string | Uint8Array<ArrayBuffer>)[] }

/**
 * Throws, with a text for the person, when the credential must not be stored.
 */
export async function checkReceived(raw: string, format: string, holders: JsonWebKey[], now = new Date()): Promise<Accepted> {
    const problem = (msg: Msg) => new Error(msg);
    let key: { x?: unknown; y?: unknown } | undefined;
    let until: number | undefined;
    let from: number | undefined;
    let chain: Accepted['chain'];
    try {
        ({ key, until, from, chain } = format === 'mso_mdoc' ? await verifyMdoc(raw, now) : await verifySdJwt(raw, now));
    } catch (e) {
        console.warn('Credential refused:', e);
        throw problem('The signature of the credential is not correct. It was not stored.');
    }
    const mine = key?.x ? holders.findIndex(h => h.x === key.x && h.y === key.y) : -1;
    if (mine < 0) {
        throw problem('The credential is not for this wallet. It was not stored.');
    }
    if (from !== undefined && from > now.getTime() + CLOCK_MS) throw problem('The credential is not valid yet. It was not stored.');
    if (until !== undefined && until <= now.getTime()) throw problem('The credential has already expired. It was not stored.');
    return { key: mine, chain };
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
    await checkDisclosures(payload, rest.filter(d => d.length > 0));
    return {
        chain: (base64urlDecodeJson(jws.split('.')[0]) as { x5c: string[] }).x5c,
        key: (payload.cnf as { jwk?: JsonWebKey } | undefined)?.jwk,
        until: seconds(payload.exp),
        from: seconds(payload.nbf),
    };
}

function seconds(date: unknown): number | undefined {
    if (date === undefined) return undefined;
    if (typeof date !== 'number') throw new Error('a date that is not a number');
    return date * 1000;
}

/**
 * The reasons of RFC 9901 §7.1 to refuse a credential. Each disclosure has its
 * digest in one place, in the credential or in another disclosure, it is of the
 * kind of that place, and it does not hide a claim that is already there.
 */
async function checkDisclosures(payload: Record<string, unknown>, disclosures: string[]): Promise<void> {
    const byDigest = new Map<string, unknown>();
    for (const d of disclosures) byDigest.set(base64urlEncode(await sha256(d)), base64urlDecodeJson(d));
    if (byDigest.size !== disclosures.length) throw new Error('a repeated disclosure');
    const seen = new Set<unknown>();
    const take = (digest: unknown, length: number): unknown[] | undefined => {
        if (typeof digest !== 'string' || seen.has(digest)) throw new Error('a wrong or repeated digest');
        seen.add(digest);
        const content = byDigest.get(digest);
        if (content === undefined) return undefined; // a decoy, or one that did not come
        byDigest.delete(digest);
        if (!Array.isArray(content) || content.length !== length) throw new Error('a disclosure in the wrong place');
        return content;
    };
    const walk = (value: unknown): void => {
        if (typeof value !== 'object' || value === null) return;
        if (Array.isArray(value)) {
            for (const element of value) {
                const hidden = typeof element === 'object' && element !== null && '...' in element;
                if (hidden && Object.keys(element).length !== 1) throw new Error('a wrong list element');
                walk(hidden ? take((element as Record<string, unknown>)['...'], 2)?.[1] : element);
            }
            return;
        }
        const { _sd: digests = [], ...members } = value as Record<string, unknown>;
        if (!Array.isArray(digests) || '...' in members) throw new Error('a reserved name');
        Object.values(members).forEach(walk);
        const names = new Set(Object.keys(members));
        for (const digest of digests) {
            const content = take(digest, 3);
            if (!content) continue;
            const name = content[1];
            if (typeof name !== 'string' || name === '_sd' || name === '...' || names.has(name)) {
                throw new Error('a claim with a reserved or repeated name');
            }
            names.add(name);
            walk(content[2]);
        }
    };
    walk(payload);
    if (byDigest.size > 0) throw new Error('a disclosure is not of this credential');
}

type CborMap = Map<unknown, unknown>;

async function verifyMdoc(raw: string, now: Date) {
    const issuerSigned = cborDecode(base64urlDecode(raw)) as CborMap;
    const [protectedHeader, unprotected, payload, signature] = issuerSigned.get('issuerAuth') as
        [Uint8Array, CborMap, Uint8Array, Uint8Array];
    const alg = (cborDecode(protectedHeader) as CborMap).get(1);
    if (alg !== -7 && alg !== -9) throw new Error('unknown COSE algorithm: ' + alg);
    const x5chain = unprotected.get(33);
    const chain = (Array.isArray(x5chain) ? x5chain : [x5chain]).map(c => bytes(c as Uint8Array));
    const key = await certificateKey(chain[0], now);
    const signed = cborEncode(['Signature1', bytes(protectedHeader), new Uint8Array(0), bytes(payload)]);
    if (!await crypto.subtle.verify(ES256, key, bytes(signature), bytes(signed))) throw new Error('wrong signature');

    const mso = cborDecode((cborDecode(payload) as Tag).value as Uint8Array) as CborMap;
    if (mso.get('digestAlgorithm') !== 'SHA-256') throw new Error('unknown digestAlgorithm');
    const valueDigests = mso.get('valueDigests') as Map<string, CborMap>;
    for (const [namespace, items] of issuerSigned.get('nameSpaces') as Map<string, Tag[]>) {
        const names = new Set<unknown>();
        for (const item of items) {
            const content = cborDecode(item.value as Uint8Array) as CborMap;
            const id = content.get('digestID');
            // The person would see one of the values, and the verifier both.
            const name = content.get('elementIdentifier');
            if (names.has(name)) throw new Error('a repeated element');
            names.add(name);
            const expected = valueDigests.get(namespace)?.get(id) as Uint8Array | undefined;
            const actual = await sha256(cborEncode(new Tag(bytes(item.value as Uint8Array), 24)));
            if (!expected || base64urlEncode(expected) !== base64urlEncode(actual)) throw new Error('a changed element');
        }
    }
    const device = (mso.get('deviceKeyInfo') as CborMap).get('deviceKey') as CborMap;
    const coordinate = (label: number) => base64urlEncode(device.get(label) as Uint8Array);
    const validity = mso.get('validityInfo') as CborMap;
    return {
        chain, key: { x: coordinate(-2), y: coordinate(-3) },
        until: instant(validity.get('validUntil')),
        from: instant(validity.get('validFrom')),
    };
}

/** cbor-x gives a Date for a date tag, and a Tag or a string for the rest. */
function instant(value: unknown): number {
    const ms = value instanceof Date ? value.getTime() : Date.parse(String(value instanceof Tag ? value.value : value));
    if (Number.isNaN(ms)) throw new Error('no validUntil or validFrom');
    return ms;
}

const bytes = (b: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(b);
