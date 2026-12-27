import { beforeEach, describe, expect, it } from 'vitest';
import { planPresentation, type Candidate } from './dcql';
import { drawPresentationConsent } from './presentationConsent';
import { hide, mdoc, sdJwt } from './test/credentials';
import type { DcqlQuery, StoredCredential } from './types';

let root: HTMLElement;
let chosen: Map<string, Candidate>;
beforeEach(() => { root = document.createElement('div'); });

async function show(query: DcqlQuery, held: StoredCredential[]) {
    drawPresentationConsent(root, await planPresentation(query, held), {
        credential: c => c.credentialConfigId, detail: c => c.issuerName, label: n => n, value: (_, v) => String(v),
    }, now => { chosen = now; });
}
const pick = (n: number, value: string) => {
    const select = root.querySelectorAll('select')[n];
    select.value = value;
    select.dispatchEvent(new Event('change'));
};
const rows = () => [...root.querySelectorAll('.consent-claim')].map(r => r.textContent);
const query = (...vcts: string[]) => vcts.map(vct => ({ id: vct, format: 'dc+sd-jwt', meta: { vct_values: [vct] } }));

describe('the consent to share', () => {
    it('shows the data of every credential, also what is always visible', async () => {
        const pid = sdJwt('pid', { country: 'ES', _sd: [await hide('name', '<b>Ada</b>')] }, { credentialConfigId: 'PID' });
        const padro = sdJwt('padro', { city: 'BCN' }, { credentialConfigId: 'Padró' });
        await show({ credentials: [{ ...query('pid')[0], claims: [{ path: ['name'] }] }, ...query('padro')] }, [pid, padro]);
        expect([...root.querySelectorAll('h3')].map(h => h.textContent)).toEqual(['PID', 'Padró']);
        expect(rows()).toEqual(['country (always visible)ES', 'name<b>Ada</b>', 'city (always visible)BCN']);
        expect(root.querySelector('b')).toBeNull();
        expect(root.querySelector('select')).toBeNull(); // nothing to choose
        expect([...chosen.keys()]).toEqual(['pid', 'padro']);
    });

    it('lets the person choose between two credentials of the same type', async () => {
        const [a, b] = ['A', 'B'].map(n => sdJwt('pid', { name: n }, { issuerName: 'Issuer ' + n }));
        await show({ credentials: query('pid') }, [a, b]);
        expect(rows()).toEqual(['name (always visible)A']);
        pick(0, '1');
        expect(rows()).toEqual(['name (always visible)B']);
        expect(chosen.get('pid')!.credential).toBe(b);
    });

    it('does not share what is optional until the person says so', async () => {
        const pid = sdJwt('pid', { name: 'Ada' });
        await show({ credentials: query('pid'), credential_sets: [{ options: [['pid']], required: false }] }, [pid]);
        expect(chosen.size).toBe(0);
        expect(rows()).toEqual([]);
        pick(0, '0');
        expect(chosen.size).toBe(1);
    });

    it('warns about the photo, and does not write its bytes', async () => {
        const licence = mdoc('mdl', { ns: { portrait: new Uint8Array([7, 7]), name: 'Ada' } });
        const ask = (...elements: string[]) => ({ credentials: [{ id: 'm', format: 'mso_mdoc', meta: { doctype_value: 'mdl' }, claims: elements.map(e => ({ path: ['ns', e] })) }] });
        await show(ask('name'), [licence]);
        expect(root.querySelector('.consent-warning')).toBeNull();
        expect(rows()).toEqual(['nameAda']);
        await show(ask('portrait'), [licence]);
        expect(root.querySelector('.consent-warning')).not.toBeNull();
        expect(root.textContent).not.toContain('7,7');
    });
});
