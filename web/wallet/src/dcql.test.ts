import 'reflect-metadata';
import { AuthorityKeyIdentifierExtension, X509CertificateGenerator } from '@peculiar/x509';
import { beforeEach, describe, expect, it } from 'vitest';
import { InvalidQueryError, isBiometric, NoMatchError, planPresentation, queriesToAnswer } from './dcql';
import { hide, hideElement, mdoc, sdJwt } from './test/credentials';
import type { DcqlCredentialQuery, DcqlQuery, StoredCredential } from './types';
import { base64urlDecodeJson } from './utils';

const PID = 'urn:eudi:pid:1';
const PADRO = 'urn:padro:1';
const MDL = 'org.iso.18013.5.1.mDL';
const NS = 'org.iso.18013.5.1';

let pid: StoredCredential;
let padro: StoredCredential;
let mdl: StoredCredential;

beforeEach(async () => {
    const locality = await hide('locality', 'Barcelona');
    pid = sdJwt(PID, {
        issuing_country: 'ES',
        _sd: [
            await hide('given_name', 'Ada'), await hide('locality', 'Not the address'), await hide('age', 40),
            await hide('address', { country: 'ES', _sd: [locality, await hide('postal_code', '08001')] }),
        ],
        nationalities: [await hideElement('ES'), await hideElement('FR')],
        status: { status_list: { idx: 1, uri: 'https://x.test' } },
        cnf: { jwk: {} },
    });
    padro = sdJwt(PADRO, { _sd: [await hide('municipality', 'Barcelona')] });
    mdl = mdoc(MDL, { [NS]: { family_name: 'Lovelace', portrait: new Uint8Array([1]) }, other: { family_name: 'Other' } });
});

const q = (id: string, vct: string, more: Partial<DcqlCredentialQuery> = {}): DcqlCredentialQuery =>
    ({ id, format: 'dc+sd-jwt', meta: { vct_values: [vct] }, ...more });
const paths = (...list: (string | number | null)[][]) => list.map(path => ({ path }));

async function only(query: DcqlCredentialQuery, held = [pid]) {
    return (await planPresentation({ credentials: [query] }, held)).candidates.get(query.id)![0];
}
const names = (disclosures: string[]) => disclosures.map(d => (base64urlDecodeJson(d) as unknown as unknown[]).at(-1));

describe('the claims asked for', () => {
    it('sends only them, and says what every verifier sees', async () => {
        const found = await only(q('pid', PID, { claims: paths(['given_name']) }));
        expect(names(found.disclosures)).toEqual(['Ada']);
        expect(found.shares).toEqual(expect.arrayContaining([
            { path: ['given_name'], value: 'Ada', always: false },
            { path: ['issuing_country'], value: 'ES', always: true },
        ]));
        expect(found.shares).toHaveLength(2); // nor the type, the key, the status or the dates
    });

    it('sends nothing that can be hidden when no claim is asked for', async () => {
        const found = await only(q('pid', PID));
        expect(found.disclosures).toEqual([]);
        expect(found.shares.map(s => s.path)).toEqual([['issuing_country']]);
    });

    it('goes by the whole path: a claim inside an object is not the one with the same name outside', async () => {
        const found = await only(q('pid', PID, { claims: paths(['address', 'locality']) }));
        const shown = Object.fromEntries(found.shares.map(s => [s.path.join('.'), s.value]));
        // The country is in the same object, and it cannot be hidden from who sees the object.
        expect(shown).toEqual({ issuing_country: 'ES', 'address.locality': 'Barcelona', 'address.country': 'ES' });
        expect(found.disclosures).toHaveLength(2);
    });

    it('gives the whole object when the object is asked for', async () => {
        const found = await only(q('pid', PID, { claims: paths(['address']) }));
        expect(found.shares.map(s => s.path.join('.')).sort())
            .toEqual(['address.country', 'address.locality', 'address.postal_code', 'issuing_country']);
    });

    it('gives one element of a list, or all', async () => {
        const one = await only(q('pid', PID, { claims: paths(['nationalities', 1]) }));
        expect(names(one.disclosures)).toEqual(['FR']);
        const all = await only(q('pid', PID, { claims: paths(['nationalities', null]) }));
        expect(names(all.disclosures)).toEqual(['ES', 'FR']);
    });

    it.each([
        ['a missing claim', [['given_name'], ['email']]],
        ['a member of a value', [['given_name', 'x']]],
        ['a list as an object', [['nationalities', 'ES']]],
        ['an index out of the list', [['nationalities', 2]]],
    ])('gives no credential with %s', async (_, list) => {
        await expect(only(q('pid', PID, { claims: paths(...list) }))).rejects.toMatchObject({ types: [PID], held: true });
    });

    it('goes by the value, with its type', async () => {
        await expect(only(q('pid', PID, { claims: [{ path: ['age'], values: [18, 40] }] }))).resolves.toBeDefined();
        await expect(only(q('pid', PID, { claims: [{ path: ['age'], values: ['40'] }] }))).rejects.toThrow(NoMatchError);
        const one = await only(q('pid', PID, { claims: [{ path: ['nationalities', null], values: ['FR'] }] }));
        expect(names(one.disclosures)).toEqual(['FR']);
    });

    it('takes the first of claim_sets that it has', async () => {
        const claims = [{ id: 'mail', path: ['email'] }, { id: 'age', path: ['age'] }, { id: 'name', path: ['given_name'] }];
        const found = await only(q('pid', PID, { claims, claim_sets: [['mail'], ['age'], ['name']] }));
        expect(names(found.disclosures)).toEqual([40]);
        await expect(only(q('pid', PID, { claims, claim_sets: [['mail', 'name']] }))).rejects.toThrow(NoMatchError);
    });

    it('says that it sends something empty', async () => {
        const empty = sdJwt(PID, { _sd: [await hide('list', []), await hide('obj', {})] });
        const found = await only(q('pid', PID, { claims: paths(['list'], ['obj']) }), [empty]);
        expect(found.disclosures).toHaveLength(2);
        expect(found.shares.map(s => [s.path[0], s.value])).toEqual([['list', []], ['obj', {}]]);
    });

    it('uses a digest once', async () => {
        const digest = await hide('name', 'Ada');
        const twice = sdJwt(PID, { a: { _sd: [digest] }, b: { _sd: [digest] } });
        await expect(only(q('pid', PID, { claims: paths(['b', 'name']) }), [twice])).rejects.toThrow(NoMatchError);
    });

    it('does not send a disclosure that the credential does not point to', async () => {
        pid.rawSdJwt += (await hide('given_name', 'Eve'), sdJwt('x', {}).rawSdJwt.split('~')[1]) + '~';
        const found = await only(q('pid', PID, { claims: paths(['given_name']) }));
        expect(names(found.disclosures)).toEqual(['Ada']);
    });
});

describe('an mdoc', () => {
    const query = (...list: string[][]): DcqlCredentialQuery =>
        ({ id: 'mdl', format: 'mso_mdoc', meta: { doctype_value: MDL }, claims: paths(...list) });

    it('goes by namespace and element', async () => {
        const found = await only(query([NS, 'family_name']), [mdl]);
        expect(found.elements).toEqual([[NS, 'family_name']]);
        expect(found.shares).toEqual([{ path: [NS, 'family_name'], value: 'Lovelace', always: false }]);
        expect(found.shares.some(isBiometric)).toBe(false);
        await expect(only(query(['family_name']), [mdl])).rejects.toThrow(NoMatchError);
        await expect(only(query([MDL, 'family_name']), [mdl])).rejects.toThrow(NoMatchError);
        await expect(only(query([NS, 'family_name', 'x']), [mdl])).rejects.toThrow(NoMatchError);
    });

    it('knows the photo', async () => {
        expect((await only(query([NS, 'portrait']), [mdl])).shares.some(isBiometric)).toBe(true);
    });

    it('is not an answer to a query for an SD-JWT VC', async () => {
        await expect(only(q('x', MDL), [mdl])).rejects.toMatchObject({ held: false });
    });
});

describe('several credentials', () => {
    const both = [q('pid', PID), q('padro', PADRO)];

    it('answers all of them', async () => {
        const plan = await planPresentation({ credentials: both }, [pid, padro]);
        expect(plan.choices).toEqual([{ required: true, options: [['pid', 'padro']] }]);
        expect(queriesToAnswer(plan, [0])).toEqual(['pid', 'padro']);
    });

    it('answers none when one is missing, and says which', async () => {
        await expect(planPresentation({ credentials: both }, [pid])).rejects.toMatchObject({ types: [PADRO], held: false });
    });

    it('has every credential of the same type', async () => {
        const other = { ...pid, id: 'other' };
        const plan = await planPresentation({ credentials: [q('pid', PID)] }, [pid, padro, other]);
        expect(plan.candidates.get('pid')!.map(c => c.credential.id)).toEqual([pid.id, 'other']);
    });

    it('has only the options that it can answer', async () => {
        const query: DcqlQuery = {
            credentials: [...both, q('gym', 'urn:gym')],
            credential_sets: [{ options: [['gym'], ['pid'], ['padro']] }, { options: [['padro']], required: false }, { options: [['gym']], required: false }],
        };
        const plan = await planPresentation(query, [pid, padro]);
        expect(plan.choices).toEqual([
            { required: true, options: [['pid'], ['padro']] }, { required: false, options: [['padro']] },
        ]);
        expect(queriesToAnswer(plan, [0, -1])).toEqual(['pid']);
        expect(queriesToAnswer(plan, [1, 0])).toEqual(['padro']);
        await expect(planPresentation(query, [])).rejects.toThrow(NoMatchError);
    });

    it('answers nothing when it cannot answer a required set, even if it can answer another', async () => {
        const credential_sets = [{ options: [['pid']] }, { options: [['gym']] }];
        await expect(planPresentation({ credentials: [...both, q('gym', 'urn:gym')], credential_sets }, [pid, padro]))
            .rejects.toMatchObject({ types: ['urn:gym'] });
    });
});

describe('trusted_authorities', () => {
    it('leaves out a credential of another authority', async () => {
        const alg = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
        const keys = await crypto.subtle.generateKey(alg, true, ['sign', 'verify']);
        const cert = await X509CertificateGenerator.createSelfSigned({
            name: 'CN=Issuer', keys, signingAlgorithm: alg, extensions: [new AuthorityKeyIdentifierExtension('0a0b0c')],
        });
        const fromJwt = sdJwt(PID, {}, {}, { x5c: [cert.toString('base64')] });
        const fromMdoc = mdoc(MDL, { [NS]: { a: 1 } }, {}, new Uint8Array(cert.rawData));
        const aki = (value: string) => [{ type: 'aki', values: [value] }];

        await expect(only(q('p', PID, { trusted_authorities: aki('CgsM') }), [pid, fromJwt])).resolves.toMatchObject({ credential: { id: fromJwt.id } });
        await expect(only(q('p', PID, { trusted_authorities: aki('AAAA') }), [pid, fromJwt])).rejects.toMatchObject({ held: false });
        const query = { id: 'm', format: 'mso_mdoc', meta: { doctype_value: MDL } };
        await expect(only({ ...query, trusted_authorities: aki('CgsM') }, [mdl, fromMdoc])).resolves.toMatchObject({ credential: { id: fromMdoc.id } });
    });

    it('does not rule out a credential by a type that it does not know', async () => {
        await expect(only(q('p', PID, { trusted_authorities: [{ type: 'etsi_tl', values: ['https://tl.test'] }] }))).resolves.toBeDefined();
    });
});

describe('a query that is not well formed', () => {
    it.each<[string, unknown]>([
        ['no query', undefined],
        ['no credentials', { credentials: [] }],
        ['the same id twice', { credentials: [q('a', PID), q('a', PADRO)] }],
        ['an id with other characters', { credentials: [q('a b', PID)] }],
        ['no meta', { credentials: [{ id: 'a', format: 'dc+sd-jwt' }] }],
        ['a type that is not in a list', { credentials: [{ id: 'a', format: 'dc+sd-jwt', meta: { vct_values: PID } }] }],
        ['an mdoc without its type', { credentials: [{ id: 'a', format: 'mso_mdoc', meta: {} }] }],
        ['no claims', { credentials: [q('a', PID, { claims: [] })] }],
        ['a claim without a path', { credentials: [q('a', PID, { claims: [{ path: [] }] })] }],
        ['claim_sets without claims', { credentials: [q('a', PID, { claim_sets: [['x']] })] }],
        ['a claim set with an unknown id', { credentials: [q('a', PID, { claims: [{ id: 'x', path: ['age'] }], claim_sets: [['y']] })] }],
        ['a credential set with an unknown id', { credentials: [q('a', PID)], credential_sets: [{ options: [['b']] }] }],
        ['a credential set without options', { credentials: [q('a', PID)], credential_sets: [{ options: [] }] }],
    ])('is refused: %s', async (_, query) => {
        await expect(planPresentation(query as DcqlQuery, [pid])).rejects.toThrow(InvalidQueryError);
    });
});
