import 'reflect-metadata';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { X509Certificate } from '@peculiar/x509';
import { allows } from './disclosure';
import { cannotIssue, checkRegistration, notRegistered, textIn, type Registration } from './registration';
import { issuer, signJwt, statusListToken, type Issuer } from './test/credentials';
import type { DcqlQuery } from './types';
import { base64urlEncode } from './utils';

let trusted = true;
vi.mock('./trust', () => ({ findProvider: async () => { if (!trusted) throw new Error('not in the list'); return 'Registrar'; } }));

const LIST = 'https://registrar.test/status-lists/1';
const party = { name: 'Shop', organization: 'Shop', identifier: 'VATES-1', country: 'ES', service: 'web', warnings: [] };
let by: Issuer;
const content = (more: object = {}) => ({
    name: 'Shop', sub: 'VATES-1', service_id: 'web', exp: Date.now() / 1000 + 60, status: { status_list: { uri: LIST, idx: 0 } }, ...more,
});
const certificate = async (more: object = {}, typ = 'rc-wrp+jwt') =>
    [{ format: 'registration_cert', data: base64urlEncode(new TextEncoder().encode(await signJwt(by, typ, content(more)))) }];

beforeEach(async () => {
    trusted = true;
    by = await issuer();
    const token = await statusListToken(by, LIST, [0, 1]);
    vi.stubGlobal('fetch', async () => new Response(token));
});

describe('the registration certificate', () => {
    it('is taken when it is correct and of the service that asks', async () => {
        await expect(checkRegistration(await certificate(), party)).resolves.toMatchObject({ registration: { sub: 'VATES-1' }, x5c: by.x5c });
    });

    it('is taken from an intermediary, which has the access certificate', async () => {
        await expect(checkRegistration(await certificate({ sub: 'VATES-9', act: { sub: 'VATES-1' } }), party)).resolves.toMatchObject({ registration: { sub: 'VATES-9' } });
        await expect(checkRegistration(await certificate({ act: { sub: 'VATES-7' } }), party)).resolves.toContain('another service');
    });

    it.each<[string, () => Promise<Parameters<typeof checkRegistration>[0]>, string]>([
        ['there is none', async () => undefined, 'could not check'],
        ['it is not well formed', async () => [{ format: 'registration_cert', data: 'AAAA' }], 'could not check'],
        ['it is another kind of token', () => certificate({}, 'jwt'), 'could not check'],
        ['it expired', () => certificate({ exp: 1 }), 'could not check'],
        ['it is revoked', () => certificate({ status: { status_list: { uri: LIST, idx: 1 } } }), 'could not check'],
        ['its signer is not in the list', async () => { trusted = false; return certificate(); }, 'could not check'],
        ['it is of another organisation', () => certificate({ sub: 'VATES-2' }), 'another service'],
        ['it is of another service', () => certificate({ service_id: 'app' }), 'another service'],
    ])('is a warning when %s', async (_, elements, message) => {
        await expect(checkRegistration(await elements(), party)).resolves.toContain(message);
    });
});

describe('what is registered', () => {
    const registration = {
        entitlements: ['https://uri.etsi.org/19475/Entitlement/PID_Provider'],
        provides_attestations: [{ format: 'dc+sd-jwt', meta: { vct_values: ['pid'] } }, { format: 'mso_mdoc', meta: { doctype_value: 'pid.mdoc' } }],
        credentials: [{ format: 'dc+sd-jwt', meta: { vct_values: ['pid'] }, claim: [{ path: ['name'] }, { path: ['address'] }, { path: ['nationalities', null] }] }],
    } as unknown as Registration;
    const query = (format: string, type: string, ...paths: (string | number | null)[][]): DcqlQuery => ({
        credentials: [{ id: 'q', format, meta: format === 'mso_mdoc' ? { doctype_value: type } : { vct_values: [type] }, claims: paths.map(path => ({ path })) }],
    } as DcqlQuery);

    it('covers a claim, what is inside it, and each element of a list', () => {
        expect(notRegistered(registration, query('dc+sd-jwt', 'pid', ['name'], ['address', 'locality'], ['nationalities', 0]))).toEqual([]);
        expect(notRegistered(registration, query('dc+sd-jwt', 'pid', ['name'], ['birthdate'], ['nationalities'])))
            .toEqual([{ type: 'pid', name: 'birthdate' }, { type: 'pid', name: 'nationalities' }]);
        expect(notRegistered(registration, query('mso_mdoc', 'pid.mdoc', ['ns', 'name']))).toEqual([{ type: 'pid.mdoc' }]);
    });

    it('says which types an issuer can issue', () => {
        expect(cannotIssue(registration, ['pid', 'pid.mdoc'])).toBeNull();
        expect(cannotIssue(registration, ['pid', 'padro'])).toContain('not registered to issue');
        expect(cannotIssue({ ...registration, entitlements: ['https://uri.etsi.org/19475/Entitlement/Service_Provider'] }, ['pid'])).toContain('as an issuer');
    });

    it('is told in the language of the person, else in English, else in the first one', () => {
        const texts = [{ lang: 'es', value: 'hola' }, { lang: 'en-GB', value: 'hello' }];
        expect([textIn('es', texts), textIn('ca', texts), textIn('ca', texts.slice(0, 1)), textIn('ca', undefined)]).toEqual(['hola', 'hello', 'hola', '']);
    });
});

describe('the policy of the issuer about who sees the credential', () => {
    const checked = async () => ({ registration: { name: '', sub: 'A', service_id: 's', entitlements: ['x'] }, x5c: by.x5c });
    it('lets in only who it names', async () => {
        const c = await checked();
        const { issuer: name, serialNumber } = new X509Certificate(by.x5c[0]);
        expect(allows(undefined, null)).toBe(true);
        expect(allows({ id: 'p', no_restrictions: true }, null)).toBe(true);
        expect(allows({ id: 'p', authorized_entitlements: ['x'] }, null)).toBe(false);
        expect(allows({ id: 'p', authorized_relying_parties: [{ identifier: 'A', service: 's' }] }, c)).toBe(true);
        expect(allows({ id: 'p', authorized_relying_parties: [{ identifier: 'A', service: 'other' }] }, c)).toBe(false);
        expect(allows({ id: 'p', authorized_entitlements: ['y'] }, c)).toBe(false);
        expect(allows({ id: 'p', roots_of_trust: [{ issuer: name, serial_number: '00' + serialNumber.toUpperCase() }] }, c)).toBe(true);
        expect(allows({ id: 'p', roots_of_trust: [{ issuer: name, serial_number: '99' }] }, c)).toBe(false);
        expect(allows({ id: 'p' }, c)).toBe(false); // a kind of policy that the wallet does not know
    });
});
