// A wallet provider for the tests of the page: it keeps the keys in memory and
// signs without asking for a passkey. Use it with vi.mock('./provider').
import { exportPublicJwk, generateKeyPair } from '../crypto';
import type { HolderKey, RemoteKey } from '../provider';

const pairs = new Map<string, CryptoKeyPair>();
export const deleted: string[] = [];
export const holderOf = (id: string): CryptoKeyPair => pairs.get(id)!;

export const fake = {
    walletAttestation: async () => 'a.wia.jwt',
    async createKeys(count: number, nonce: string): Promise<{ keys: RemoteKey[]; attestation: string }> {
        const keys: RemoteKey[] = [];
        for (let i = 0; i < count; i++) {
            const pair = await generateKeyPair();
            const id = crypto.randomUUID();
            pairs.set(id, pair);
            keys.push({ id, jwk: await exportPublicJwk(pair) });
        }
        return { keys, attestation: 'ka.' + btoa(JSON.stringify({ nonce, keys: keys.map(k => k.jwk) })) + '.sig' };
    },
    async deleteKeys(keys: HolderKey[]): Promise<void> {
        for (const k of keys) if ('id' in k) { pairs.delete(k.id); deleted.push(k.id); }
    },
    signAll: (items: { key: HolderKey; data: Uint8Array }[]): Promise<Uint8Array[]> => Promise.all(items.map(async ({ key, data }) => {
        const pair = 'id' in key ? pairs.get(key.id) : key;
        if (!pair) throw new Error('unknown key');
        return new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, pair.privateKey, data as Uint8Array<ArrayBuffer>));
    })),
};

/** jsdom does not open dialogs. */
export function dialogs(): void {
    Object.assign(HTMLDialogElement.prototype, {
        showModal(this: HTMLDialogElement) { this.setAttribute('open', ''); },
        close(this: HTMLDialogElement) { this.removeAttribute('open'); this.dispatchEvent(new Event('close')); },
    });
}
