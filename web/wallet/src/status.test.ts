import { beforeEach, describe, expect, it, vi } from 'vitest';
import { currentStatus, forgetStatusLists, knownStatus } from './status';
import { issuer, sdJwt, signedMdoc, statusListToken, type Issuer } from './test/credentials';
import { generateHolderKeyPair } from './crypto';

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
