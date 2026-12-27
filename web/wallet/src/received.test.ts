import { beforeAll, describe, expect, it, vi } from 'vitest';
import { exportPublicJwk, generateHolderKeyPair } from './crypto';
import { checkReceived } from './received';
import { hide, issuer, signedMdoc, signedSdJwt, type Issuer } from './test/credentials';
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
    mine = await generateHolderKeyPair();
    jwk = await exportPublicJwk(mine);
});

const flip = (bytes: Uint8Array, at: number) => { bytes[at] ^= 1; return bytes; };

describe('a received SD-JWT VC', () => {
    const check = (raw: string) => checkReceived(raw, 'dc+sd-jwt', jwk);
    const good = async (payload = {}) => signedSdJwt(by, mine, {
        _sd: [await hide('address', { _sd: [await hide('locality', 'BCN')] })], ...payload,
    });

    it('is taken when it is correct, also with one disclosure inside another', async () => {
        await expect(check(await good())).resolves.toBeUndefined();
    });

    it('is refused when it is changed', async () => {
        const [jwt, ...rest] = (await good()).split('~');
        const [header, , signature] = jwt.split('.');
        await expect(check([header, base64urlEncodeJson({ vct: 'urn:pid', cnf: { jwk } }), signature].join('.') + '~')).rejects.toThrow(WRONG);
        await expect(check([jwt, base64urlEncodeJson(['salt', 'name', 'Eve']), ...rest].join('~'))).rejects.toThrow(WRONG);
        await expect(check(base64urlEncodeJson({ alg: 'ES256', typ: 'dc+sd-jwt' }) + jwt.slice(jwt.indexOf('.')) + '~')).rejects.toThrow(WRONG);
    });

    it('is refused when it is for another key, or for none', async () => {
        await expect(check(await signedSdJwt(by, await generateHolderKeyPair()))).rejects.toThrow(NOT_MINE);
        await expect(check(await good({ cnf: undefined }))).rejects.toThrow(NOT_MINE);
    });

    it('is refused when it, or the certificate of the issuer, has expired', async () => {
        await expect(check(await good({ exp: 1 }))).rejects.toThrow(EXPIRED);
        await expect(check(await signedSdJwt(await issuer(-1), mine))).rejects.toThrow(WRONG);
    });
});

describe('a received mdoc', () => {
    const check = (raw: string) => checkReceived(raw, 'mso_mdoc', jwk);

    it('is taken when it is correct', async () => {
        await expect(check(await signedMdoc(by, mine, { name: 'Ada', photo: new Uint8Array(3) }))).resolves.toBeUndefined();
    });

    it('is refused when a value, or the signature, is changed', async () => {
        const raw = base64urlDecode(await signedMdoc(by, mine, { name: 'Ada' }));
        const name = Buffer.from(raw).indexOf('Ada');
        await expect(check(base64urlEncode(flip(raw.slice(), name)))).rejects.toThrow(WRONG);
        await expect(check(base64urlEncode(flip(raw.slice(), raw.length - 1)))).rejects.toThrow(WRONG);
    });

    it('is refused when it is for another key, or has expired', async () => {
        await expect(check(await signedMdoc(by, await generateHolderKeyPair(), {}))).rejects.toThrow(NOT_MINE);
        const validityInfo = new Map([['validUntil', new Date(1000)]]);
        await expect(check(await signedMdoc(by, mine, {}, { validityInfo }))).rejects.toThrow(EXPIRED);
    });
});
