// Credentials for the tests, built as an issuer does: with real digests.
import 'reflect-metadata';
import { X509CertificateGenerator } from '@peculiar/x509';
import { Encoder, Tag } from 'cbor-x';
import { buildJwt, exportPublicJwk, sha256 } from '../crypto';
import type { StoredCredential } from '../types';
import { base64urlDecode, base64urlEncode, base64urlEncodeJson } from '../utils';

const disclosures: string[] = [];

/** A member that is only seen with its disclosure: { _sd: [await hide('name', value)] }. */
export async function hide(name: string, value: unknown): Promise<string> {
    return digest(['salt-' + disclosures.length, name, value]);
}

/** An element of a list that is only seen with its disclosure. */
export async function hideElement(value: unknown): Promise<{ '...': string }> {
    return { '...': await digest(['salt-' + disclosures.length, value]) };
}

async function digest(content: unknown[]): Promise<string> {
    const raw = base64urlEncodeJson(content);
    disclosures.push(raw);
    return base64urlEncode(await sha256(raw));
}

const stored = (o: Partial<StoredCredential>): StoredCredential => ({
    id: crypto.randomUUID(), rawSdJwt: '', format: 'dc+sd-jwt', issuer: 'https://issuer.test', issuerName: 'Issuer',
    credentialConfigId: 'pid', vct: '', claims: {}, metadata: { alg: 'ES256', issuedAt: null, expiresAt: null },
    holderKey: {} as CryptoKeyPair, issuedAt: 0, ...o,
});

/** Takes the disclosures made with hide() since the last call. */
export function sdJwt(vct: string, payload: object, more: Partial<StoredCredential> = {}, header: object = {}): StoredCredential {
    const jwt = [{ alg: 'ES256', typ: 'dc+sd-jwt', ...header }, { iss: 'https://issuer.test', iat: 1, exp: 2, vct, ...payload }]
        .map(base64urlEncodeJson).join('.') + '.c2ln';
    const raw = [jwt, ...disclosures.splice(0)].join('~') + '~';
    return stored({ rawSdJwt: raw, vct, ...more });
}

const codec = new Encoder({ useRecords: false, mapsAsObjects: false, variableMapSize: true, tagUint8Array: false });
const cbor = (v: unknown) => new Uint8Array(codec.encode(v));

export function mdoc(docType: string, namespaces: Record<string, Record<string, unknown>>, more: Partial<StoredCredential> = {}, x5chain?: Uint8Array): StoredCredential {
    let digestID = 0;
    const nameSpaces = new Map(Object.entries(namespaces).map(([ns, elements]) => [ns, Object.entries(elements).map(
        ([elementIdentifier, elementValue]) => new Tag(cbor(new Map<string, unknown>(Object.entries(
            { digestID: digestID++, random: new Uint8Array(16), elementIdentifier, elementValue }))), 24))]));
    const mso = cbor(new Tag(cbor(new Map([['docType', docType]])), 24));
    const issuerAuth = [cbor(new Map([[1, -7]])), new Map(x5chain ? [[33, x5chain]] : []), mso, new Uint8Array(64)];
    const raw = base64urlEncode(cbor(new Map<string, unknown>([['nameSpaces', nameSpaces], ['issuerAuth', issuerAuth]])));
    return stored({ rawSdJwt: raw, format: 'mso_mdoc', vct: docType, ...more });
}

// --- Signed credentials ---

const ES256 = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
const DAY = 24 * 60 * 60 * 1000;

export interface Issuer { keys: CryptoKeyPair; der: Uint8Array<ArrayBuffer>; x5c: string[] }

/** An issuer with a certificate valid from yesterday, for these days. */
export async function issuer(days = 1): Promise<Issuer> {
    const keys = await crypto.subtle.generateKey(ES256, true, ['sign', 'verify']);
    const cert = await X509CertificateGenerator.createSelfSigned({
        name: 'CN=Issuer', keys, signingAlgorithm: ES256,
        notBefore: new Date(Date.now() - DAY * 2), notAfter: new Date(Date.now() + days * DAY),
    });
    return { keys, der: new Uint8Array(cert.rawData), x5c: [cert.toString('base64')] };
}

export const signJwt = (by: Issuer, typ: string, payload: object): Promise<string> =>
    buildJwt({ alg: 'ES256', typ, x5c: by.x5c }, payload as Record<string, unknown>, by.keys.privateKey);

/** A signed SD-JWT VC with the disclosures made with hide(). */
export async function signedSdJwt(by: Issuer, holder: CryptoKeyPair, payload: object = {}): Promise<string> {
    const jwt = await signJwt(by, 'dc+sd-jwt', {
        vct: 'urn:pid', exp: Date.now() / 1000 + 3600, cnf: { jwk: await exportPublicJwk(holder) }, ...payload,
    });
    return [jwt, ...disclosures.splice(0)].join('~') + '~';
}

/** A signed mdoc; mso replaces members of the MSO. */
export async function signedMdoc(
    by: Issuer, holder: CryptoKeyPair, elements: Record<string, unknown>, mso: Record<string, unknown> = {},
): Promise<string> {
    const { x, y } = await exportPublicJwk(holder);
    const items = Object.entries(elements).map(([elementIdentifier, elementValue], digestID) =>
        new Tag(cbor(new Map<string, unknown>(Object.entries({ digestID, random: new Uint8Array(16), elementIdentifier, elementValue }))), 24));
    const digests = new Map(await Promise.all(items.map(async (item, i) => [i, await sha256(cbor(item))] as const)));
    const payload = cbor(new Tag(cbor(new Map<string, unknown>(Object.entries({
        version: '1.0', digestAlgorithm: 'SHA-256', docType: 'pid', valueDigests: new Map([['pid', digests]]),
        deviceKeyInfo: new Map([['deviceKey', new Map<number, unknown>([[1, 2], [-1, 1], [-2, base64urlDecode(x!)], [-3, base64urlDecode(y!)]])]]),
        validityInfo: new Map([['validFrom', new Tag(new Date().toISOString(), 0)], ['validUntil', new Tag(new Date(Date.now() + DAY).toISOString(), 0)]]),
        ...mso,
    }))), 24));
    const header = cbor(new Map([[1, -7]]));
    const signature = new Uint8Array(await crypto.subtle.sign(ES256, by.keys.privateKey, cbor(['Signature1', header, new Uint8Array(0), payload])));
    return base64urlEncode(cbor(new Map<string, unknown>([
        ['nameSpaces', new Map([['pid', items]])],
        ['issuerAuth', [header, new Map([[33, by.der]]), payload, signature]],
    ])));
}

/** A status list token; values is the status of each index, with 2 bits each. */
export async function statusListToken(by: Issuer, uri: string, values: number[], payload: object = {}): Promise<string> {
    const bytes = new Uint8Array(Math.ceil(values.length / 4));
    values.forEach((v, i) => { bytes[i >> 2] |= v << (i % 4) * 2; });
    const zlib = new Response(bytes).body!.pipeThrough(new CompressionStream('deflate'));
    const lst = base64urlEncode(new Uint8Array(await new Response(zlib).arrayBuffer()));
    return signJwt(by, 'statuslist+jwt', { sub: uri, iat: 1, ttl: 60, status_list: { bits: 2, lst }, ...payload });
}
