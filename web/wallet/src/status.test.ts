import { beforeEach, describe, expect, it, vi } from 'vitest';
import { currentStatus, forgetStatusLists, knownStatus } from './status';
import { issuer, sdJwt, signedMdoc, statusListToken, type Issuer } from './test/credentials';
import { generateHolderKeyPair } from './crypto';
import { base64urlEncode } from './utils';

const URI = 'https://issuer.test/list';
let by: Issuer;
let token: string;
const fetched = vi.fn();
beforeEach(async () => {
    by ??= await issuer();
    forgetStatusLists();
    fetched.mockReset();
    fetched.mockImplementation(async () => new Response(token));
    vi.stubGlobal('fetch', fetched);
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    token = await statusListToken(by, URI, [0, 1, 2, 3, 0, 1]);
});

const zlib = async (bytes: Uint8Array<ArrayBuffer>) => base64urlEncode(new Uint8Array(
    await new Response(new Response(bytes).body!.pipeThrough(new CompressionStream('deflate'))).arrayBuffer()));

const at = (idx: number, uri = URI) => sdJwt('urn:pid', { status: { status_list: { idx, uri } } });

describe('the status of a credential', () => {
    it.each([[0, 'valid'], [1, 'revoked'], [2, 'suspended'], [3, 'unknown'], [5, 'revoked'], [900, 'unknown']])(
        'index %i of the list: %s', async (idx, status) => {
            expect(knownStatus(at(idx))).toBe('unknown');
            await expect(currentStatus(at(idx))).resolves.toBe(status);
        });

    it('reads the status of an mdoc from its MSO', async () => {
        const status = new Map([['status_list', new Map<string, unknown>([['idx', 1], ['uri', URI]])]]);
        const raw = await signedMdoc(by, await generateHolderKeyPair(), { name: 'Ada' }, { status });
        await expect(currentStatus({ ...at(0), format: 'mso_mdoc', rawSdJwt: raw })).resolves.toBe('revoked');
    });

    it('needs no list when it has expired, was revoked before or has no status', async () => {
        const expired = { ...at(0), metadata: { alg: '', issuedAt: null, expiresAt: '2020-01-01T00:00:00Z' } };
        await expect(currentStatus(expired)).resolves.toBe('expired');
        await expect(currentStatus({ ...at(0), revoked: true })).resolves.toBe('revoked');
        await expect(currentStatus(sdJwt('urn:pid', {}))).resolves.toBe('valid');
        expect(fetched).not.toHaveBeenCalled();
    });

    it.each<[string, unknown]>([
        ['an index that is a text', { status_list: { uri: URI, idx: '0' } }],
        ['a list without an address', { status_list: { idx: 0 } }],
        ['another mechanism', { identifier_list: { uri: URI, id: 'AA' } }],
        ['a text', 'revoked'],
        ['nothing', null],
    ])('is not valid when the status has %s', async (_, status) => {
        const credential = sdJwt('urn:pid', { status });
        expect(knownStatus(credential)).toBe('unknown');
        await expect(currentStatus(credential)).resolves.toBe('unknown');
    });

    it.each([[1, 9, 1], [4, 1, 2], [8, 2, 1]])('reads a list of %i bits', async (bits, idx, value) => {
        const lst = await zlib(new Uint8Array([0b0010_0000, 0b0000_0010, 1]));
        token = await statusListToken(by, URI, [], { status_list: { bits, lst } });
        await expect(currentStatus(at(idx))).resolves.toBe(value === 1 ? 'revoked' : 'suspended');
        await expect(currentStatus(at(0))).resolves.toBe(bits === 8 ? 'unknown' : 'valid');
    });

    it('does not read a list that grows without end', async () => {
        const lst = await zlib(new Uint8Array(20 * 1024 * 1024));
        token = await statusListToken(by, URI, [], { status_list: { bits: 2, lst } });
        await expect(currentStatus(at(0))).resolves.toBe('unknown');
    });

    it('asks once for several credentials at the same time', async () => {
        await expect(Promise.all([0, 1, 2].map(i => currentStatus(at(i))))).resolves.toEqual(['valid', 'revoked', 'suspended']);
        expect(fetched).toHaveBeenCalledTimes(1);
    });

    it('asks again when the list expires before its ttl', async () => {
        const now = new Date();
        token = await statusListToken(by, URI, [0], { exp: now.getTime() / 1000 + 10 });
        await currentStatus(at(0), now);
        token = await statusListToken(by, URI, [1]);
        await expect(currentStatus(at(0), new Date(now.getTime() + 11_000))).resolves.toBe('revoked');
    });

    it('asks for the list once, until its ttl', async () => {
        const now = new Date();
        await currentStatus(at(0), now);
        await currentStatus(at(1), new Date(now.getTime() + 59_000));
        expect(fetched).toHaveBeenCalledTimes(1);
        await currentStatus(at(1), new Date(now.getTime() + 61_000));
        expect(fetched).toHaveBeenCalledTimes(2);
    });

    it.each<[string, () => Promise<unknown>]>([
        ['no network', async () => fetched.mockRejectedValue(new Error('offline'))],
        ['an HTTP error', async () => fetched.mockResolvedValue(new Response(token, { status: 500 }))],
        ['the list of another address', async () => { token = await statusListToken(by, URI + '2', [0]); }],
        ['an expired list', async () => { token = await statusListToken(by, URI, [0], { exp: 1 }); }],
        ['a changed list', async () => { token = token.slice(0, -6) + 'AAAAAA'; }],
        ['an expired signer', async () => { token = await statusListToken(await issuer(-1), URI, [0]); }],
    ])('never says valid with %s', async (_, prepare) => {
        await prepare();
        await expect(currentStatus(at(0))).resolves.toBe('unknown');
    });

    it('does not go to an address that is not https', async () => {
        await expect(currentStatus(at(0, 'http://issuer.test/list'))).resolves.toBe('unknown');
        expect(fetched).not.toHaveBeenCalled();
    });
});
