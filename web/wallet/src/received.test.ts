import { Encoder, Tag } from 'cbor-x';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { exportPublicJwk, generateKeyPair } from './crypto';
import { checkReceived } from './received';
import { hide, hideElement, issuer, signedMdoc, signedSdJwt, statusListToken, type Issuer } from './test/credentials';
import { base64urlDecode, base64urlEncode, base64urlEncodeJson } from './utils';

const WRONG = 'signature of the credential is not correct';
const NOT_MINE = 'not for this wallet';
const EXPIRED = 'already expired';

let by: Issuer;
let mine: CryptoKeyPair;
let jwk: JsonWebKey;
beforeAll(async () => {
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    by = await issuer();
    mine = await generateKeyPair();
    jwk = await exportPublicJwk(mine);
});

const flip = (bytes: Uint8Array, at: number) => { bytes[at] ^= 1; return bytes; };

describe('a received SD-JWT VC', () => {
    const check = (raw: string) => checkReceived(raw, 'dc+sd-jwt', [jwk]);
    const good = async (payload = {}) => signedSdJwt(by, mine, {
        _sd: [await hide('address', { _sd: [await hide('locality', 'BCN')] })], ...payload,
    });

    it('is taken when it is correct, also with one disclosure inside another', async () => {
        await expect(check(await good())).resolves.toMatchObject({ key: 0 });
    });

    it('is refused when it is changed', async () => {
        const [jwt, ...rest] = (await good()).split('~');
        const [header, , signature] = jwt.split('.');
        await expect(check([header, base64urlEncodeJson({ vct: 'urn:pid', cnf: { jwk } }), signature].join('.') + '~')).rejects.toThrow(WRONG);
        await expect(check([jwt, base64urlEncodeJson(['salt', 'name', 'Eve']), ...rest].join('~'))).rejects.toThrow(WRONG);
        await expect(check(base64urlEncodeJson({ alg: 'ES256', typ: 'dc+sd-jwt' }) + jwt.slice(jwt.indexOf('.')) + '~')).rejects.toThrow(WRONG);
    });

    it('is refused when it is for another key, or for none', async () => {
        await expect(check(await signedSdJwt(by, await generateKeyPair()))).rejects.toThrow(NOT_MINE);
        await expect(check(await good({ cnf: undefined }))).rejects.toThrow(NOT_MINE);
    });

    it.each<[string, () => Promise<object>]>([
        ['a digest twice', async () => { const d = await hide('a', 1); return { _sd: [d, d] }; }],
        ['a name that is already there', async () => ({ name: 'Ada', _sd: [await hide('name', 'Eve')] })],
        ['a reserved name', async () => ({ _sd: [await hide('_sd', [])] })],
        ['an element of a list as a member', async () => ({ _sd: [(await hideElement('x'))['...']] })],
        ['a member as an element of a list', async () => ({ list: [{ '...': await hide('a', 1) }] })],
        ['a date that is a text', async () => ({ exp: '99999999999' })],
    ])('is refused with %s', async (_, payload) => {
        await expect(check(await signedSdJwt(by, mine, await payload()))).rejects.toThrow(WRONG);
    });

    it('is refused when a disclosure comes twice', async () => {
        const raw = await signedSdJwt(by, mine, { _sd: [await hide('a', 1)] });
        await expect(check(raw + raw.split('~')[1] + '~')).rejects.toThrow(WRONG);
    });

    it('is taken with elements of a list, and with digests that point to nothing', async () => {
        await expect(check(await good({ list: [await hideElement('x'), { '...': 'decoy' }], more: { _sd: ['other'] } }))).resolves.toMatchObject({ key: 0 });
    });

    it('is refused before its first day, with some room for the clock', async () => {
        const inMinutes = (m: number) => ({ nbf: Date.now() / 1000 + m * 60 });
        await expect(check(await good(inMinutes(60)))).rejects.toThrow('not valid yet');
        await expect(check(await good(inMinutes(2)))).resolves.toMatchObject({ key: 0 });
    });

    it('is refused when only one half of the key is ours', async () => {
        await expect(check(await good({ cnf: { jwk: { ...jwk, y: jwk.x } } }))).rejects.toThrow(NOT_MINE);
    });

    it('is refused when what is signed is not a credential', async () => {
        const list = await statusListToken(by, 'https://issuer.test/list', [0]);
        await expect(check(list + '~')).rejects.toThrow(WRONG);
    });

    it('is refused when it, or the certificate of the issuer, has expired', async () => {
        await expect(check(await good({ exp: 1 }))).rejects.toThrow(EXPIRED);
        await expect(check(await signedSdJwt(await issuer(-1), mine))).rejects.toThrow(WRONG);
    });
});

describe('a received mdoc', () => {
    const check = (raw: string) => checkReceived(raw, 'mso_mdoc', [jwk]);

    it('is taken when it is correct', async () => {
        await expect(check(await signedMdoc(by, mine, { name: 'Ada', photo: new Uint8Array(3) }))).resolves.toMatchObject({ key: 0 });
    });

    it('is refused when a value, or the signature, is changed', async () => {
        const raw = base64urlDecode(await signedMdoc(by, mine, { name: 'Ada' }));
        const name = Buffer.from(raw).indexOf('Ada');
        await expect(check(base64urlEncode(flip(raw.slice(), name)))).rejects.toThrow(WRONG);
        await expect(check(base64urlEncode(flip(raw.slice(), raw.length - 1)))).rejects.toThrow(WRONG);
    });

    it('is refused with an element that is not signed, or is there twice', async () => {
        const encoder = new Encoder({ useRecords: false, mapsAsObjects: false, variableMapSize: true, tagUint8Array: false });
        const change = async (elements: Record<string, unknown>, edit: (items: Tag[]) => void) => {
            const doc = encoder.decode(base64urlDecode(await signedMdoc(by, mine, elements))) as Map<string, unknown>;
            edit((doc.get('nameSpaces') as Map<string, Tag[]>).get('pid')!);
            return base64urlEncode(new Uint8Array(encoder.encode(doc)));
        };
        const item = (digestID: number) => new Tag(new Uint8Array(encoder.encode(new Map<string, unknown>(
            [['digestID', digestID], ['random', new Uint8Array(16)], ['elementIdentifier', 'age'], ['elementValue', 99]]))), 24);
        await expect(check(await change({ name: 'Ada' }, () => {}))).resolves.toMatchObject({ key: 0 });
        await expect(check(await change({ name: 'Ada' }, items => items.push(item(7))))).rejects.toThrow(WRONG);
        await expect(check(await change({ name: 'Ada' }, items => items.push(items[0])))).rejects.toThrow(WRONG);
    });

    it('is refused with digests of another kind', async () => {
        await expect(check(await signedMdoc(by, mine, {}, { digestAlgorithm: 'SHA-512' }))).rejects.toThrow(WRONG);
    });

    it('is refused when it is for another key, or has expired', async () => {
        await expect(check(await signedMdoc(by, await generateKeyPair(), {}))).rejects.toThrow(NOT_MINE);
        const validityInfo = new Map([['validFrom', new Date(0)], ['validUntil', new Date(1000)]]);
        const later = new Map([['validFrom', new Date(Date.now() + 9e6)], ['validUntil', new Date(Date.now() + 9e7)]]);
        await expect(check(await signedMdoc(by, mine, {}, { validityInfo: later }))).rejects.toThrow('not valid yet');
        await expect(check(await signedMdoc(by, mine, {}, { validityInfo }))).rejects.toThrow(EXPIRED);
    });
});
