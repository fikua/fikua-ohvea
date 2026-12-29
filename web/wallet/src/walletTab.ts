// What the person can do with the whole wallet: see what it is, move to another
// one, and delete it (ARF 3.0, DASH_09, ISSU_23b, topic 34 and WIAM_13).
import { version } from '../package.json';
import { entryOf, exportWallet, openMigration, type CredentialInfo } from './backup';
import { PASSKEY_KEY, PID_PROVIDER, RESTORE_KEY, REVOCATION_CODE_KEY, SESSION_KEY, UNIT_KEY, WALLET_PROVIDER_BASE } from './constants';
import { $, askPassword, button, download, element } from './dom';
import { t, tr } from './i18n';
import { revokeWallet } from './provider';
import { eraseAll, getAllActivity, getAllCredentials, logActivity, restoreActivity } from './storage';
import { other } from './history';
import type { StoredCredential } from './types';

interface Actions {
    nameOf(c: StoredCredential): string;
    /** Asks an issuer for a credential of the other wallet. */
    ask(credential: CredentialInfo): Promise<void>;
    redraw(): Promise<void>;
}

export function initWalletTab({ nameOf, ask, redraw }: Actions): void {
    $('wallet-version').textContent = version;
    $('wallet-pid-provider').textContent = PID_PROVIDER;
    ($('wallet-certification') as HTMLAnchorElement).href = WALLET_PROVIDER_BASE + '/certification';

    $('btn-wallet-export').addEventListener('click', () => { void moveOut(nameOf); });
    $('btn-wallet-import').addEventListener('click', () => $('wallet-import-file').click());
    $('wallet-import-file').addEventListener('change', async event => {
        const input = event.target as HTMLInputElement;
        const file = input.files?.[0];
        if (!file) return;
        await moveIn(await file.text(), message);
        input.value = '';
        await redraw();
        renderToRestore(ask);
    });
    $('btn-wallet-reset').addEventListener('click', () => { void reset(); });
    renderToRestore(ask);
}

const message = (text: string) => { $('wallet-message').textContent = text; };

async function moveOut(nameOf: Actions['nameOf']): Promise<void> {
    const credentials = await getAllCredentials();
    const answer = await askPassword('Move to another wallet',
        'The file has your activity and the list of the credentials. It does not have the credentials: the other wallet asks for them again. The file is encrypted with this password.',
        credentials.map(c => ({ id: c.id, text: nameOf(c) + ' — ' + c.issuerName })));
    if (!answer) return;
    const picked = credentials.filter(c => answer.picked.includes(c.id));
    download('ohvea-wallet.jwe', await exportWallet(await getAllActivity(), picked, answer.password), 'application/jose');
    message(t('The file is ready. Keep it until the other wallet has everything. Then delete this wallet.'));
}

/** Reads the file of another wallet: its activity comes in, and its credentials wait for the person. */
export async function moveIn(file: string, say: (text: string) => void): Promise<void> {
    const answer = await askPassword('Bring from another wallet', 'Write the password of the file.');
    if (!answer) return;
    try {
        const data = await openMigration(file, answer.password);
        const known = new Set((await getAllActivity()).map(a => a.transaction?.transactionIdentifier));
        for (const t of data.transactionLog) {
            if (!known.has(t.transactionIdentifier)) await restoreActivity(entryOf(t));
        }
        const held = new Set((await getAllCredentials()).map(c => c.vct + ' ' + c.issuer));
        save([...new Map([...toRestore(), ...data.listOfCredentials].map(c => [key(c), c])).values()].filter(c => !held.has(key(c))));
        await logActivity('Data of another wallet received', '', '', 'request', undefined, other('Import from another wallet'));
        say(t('The activity is here. Ask again for each credential in the Credentials tab.'));
    } catch (e) {
        say(tr((e as Error).message));
    }
}

const key = (c: CredentialInfo) => c.credentialIdentifier + ' ' + c.supplyPointURL;

function toRestore(): CredentialInfo[] {
    try {
        return JSON.parse(localStorage.getItem(RESTORE_KEY) ?? '[]') as CredentialInfo[];
    } catch {
        return [];
    }
}

function save(list: CredentialInfo[]): void {
    if (list.length > 0) localStorage.setItem(RESTORE_KEY, JSON.stringify(list));
    else localStorage.removeItem(RESTORE_KEY);
}

/** A credential of the other wallet that is here now is no longer asked for. */
export function restored(credential: StoredCredential): void {
    save(toRestore().filter(c => key(c) !== credential.vct + ' ' + credential.issuer));
}

/** The credentials of the other wallet that this one does not have yet. */
export function renderToRestore(ask: Actions['ask']): void {
    const list = toRestore();
    $('restore-list').replaceChildren(...(list.length === 0 ? [] : [
        element('h3', '', t('From your other wallet')),
        ...list.map(credential => element('div', 'restore-item', '',
            element('span', '', credential.credentialIdentifier + ' — ' + credential.issuerName),
            button('Ask again', () => ask(credential), 'btn btn-accent btn-sm'),
            button('Leave it', () => { save(toRestore().filter(c => key(c) !== key(credential))); renderToRestore(ask); }, 'btn btn-sm'))),
    ]));
}

async function reset(): Promise<void> {
    if (!confirm(t('Delete this wallet? It is revoked for ever, and its credentials, keys and activity are deleted. This cannot be undone.'))) return;
    try {
        await revokeWallet();
    } catch (e) {
        message(tr((e as Error).message));
        return;
    }
    await wipe();
    location.replace(location.pathname);
}

/** Leaves this browser as if the wallet had never been here. The language and the theme stay. */
export async function wipe(): Promise<void> {
    await eraseAll();
    localStorage.removeItem(PASSKEY_KEY);
    localStorage.removeItem(RESTORE_KEY);
    localStorage.removeItem(REVOCATION_CODE_KEY);
    localStorage.removeItem(UNIT_KEY);
    sessionStorage.removeItem(SESSION_KEY);
    sessionStorage.clear();
}
