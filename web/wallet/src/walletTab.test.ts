import { readFileSync } from 'node:fs';
import { beforeEach, expect, it, vi } from 'vitest';
import { exportWallet } from './backup';
import * as constants from './constants';
import { RESTORE_KEY } from './constants';
import { _resetDbForTest, getAllActivity, getAllCredentials, saveCredential } from './storage';
import { sdJwt } from './test/credentials';
import { dialogs } from './test/provider';
import { moveIn, renderToRestore, restored, wipe } from './walletTab';
import type { ActivityEntry } from './types';

const PASSWORD = 'correct horse battery';
const $ = (id: string) => document.getElementById(id)!;
const old: ActivityEntry = { id: 7, action: 'Credential presented', credentialName: 'PID', issuerOrVerifier: 'Shop', type: 'presented', timestamp: 1000, details: null };
const padro = sdJwt('urn:padro', {}, { issuer: 'https://padro.test' });
const pid = sdJwt('urn:eudi:pid:1', {}, { issuer: 'https://pid.test' });

beforeEach(() => {
    indexedDB = new IDBFactory();
    _resetDbForTest();
    localStorage.clear();
    dialogs();
    document.body.innerHTML = new DOMParser().parseFromString(readFileSync('index.html', 'utf8'), 'text/html').body.innerHTML;
});

async function bring(file: string, password = PASSWORD) {
    const say = vi.fn();
    const done = moveIn(file, say);
    ($('password-input') as HTMLInputElement).value = password;
    $('password-form').dispatchEvent(new Event('submit', { cancelable: true }));
    await done;
    return say.mock.calls[0]?.[0] as string;
}

it('brings the activity once, and asks again only for what is missing, the PID first', async () => {
    const file = await exportWallet([old], [padro, pid], PASSWORD);
    expect(await bring(file)).toContain('activity is here');
    await bring(file);
    expect((await getAllActivity()).filter(a => a.action.startsWith('Credential presented'))).toHaveLength(1);

    const ask = vi.fn();
    renderToRestore(ask);
    const again = () => [...document.querySelectorAll<HTMLElement>('#restore-list .restore-item')];
    expect(again().map(i => i.textContent)).toEqual([expect.stringContaining('urn:eudi:pid:1'), expect.stringContaining('urn:padro')]);
    again()[0].querySelector('button')!.click();
    expect(ask).toHaveBeenCalledWith(expect.objectContaining({ supplyPointURL: 'https://pid.test' }));

    restored(pid);
    renderToRestore(ask);
    expect(again()).toHaveLength(1);
    again()[0].querySelectorAll('button')[1].click();
    expect(again()).toHaveLength(0);
    expect(localStorage.getItem(RESTORE_KEY)).toBeNull();
});

it('does not ask again for a credential that is here', async () => {
    await saveCredential(pid);
    await bring(await exportWallet([], [padro, pid], PASSWORD));
    expect(JSON.parse(localStorage.getItem(RESTORE_KEY)!)).toHaveLength(1);
});

it('changes nothing with a wrong password', async () => {
    expect(await bring(await exportWallet([old], [pid], PASSWORD), 'another password')).toContain('not correct');
    expect(await getAllActivity()).toHaveLength(0);
    expect(localStorage.getItem(RESTORE_KEY)).toBeNull();
});

it('leaves nothing of the wallet in the browser, and keeps the language', async () => {
    const keys = Object.entries(constants).filter(([name]) => /^(PASSKEY|RESTORE|REVOCATION_CODE|UNIT)_KEY$/.test(name)).map(([, key]) => key as string);
    expect(keys).toHaveLength(4);
    keys.forEach(key => localStorage.setItem(key, 'x'));
    localStorage.setItem('ohvea-lang', 'ca');
    sessionStorage.setItem(constants.SESSION_KEY, 'x');
    await saveCredential(pid);
    await wipe();
    expect(Object.keys(localStorage)).toEqual(['ohvea-lang']);
    expect(sessionStorage).toHaveLength(0);
    expect(await getAllCredentials()).toEqual([]);
});
