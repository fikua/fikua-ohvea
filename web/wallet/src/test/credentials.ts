// Credentials for the tests, built as an issuer does: with real digests.
import { Encoder, Tag } from 'cbor-x';
import { sha256 } from '../crypto';
import type { StoredCredential } from '../types';
import { base64urlEncode, base64urlEncodeJson } from '../utils';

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
