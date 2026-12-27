import { DB_NAME, DB_VERSION, STORE_CREDENTIALS, STORE_ACTIVITY, STORE_GRANTS } from './constants';
import { deletion, type Transaction } from './history';
import type { StoredCredential, ActivityEntry, Grant } from './types';

let db: IDBDatabase | null = null;

/** @internal Reset cached db reference (for testing only). */
export function _resetDbForTest(): void {
    if (db) { db.close(); db = null; }
}

export function openDb(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
        if (db) return resolve(db);
        const request = indexedDB.open(DB_NAME, DB_VERSION);
        request.onupgradeneeded = (e) => {
            const idb = (e.target as IDBOpenDBRequest).result;
            if (!idb.objectStoreNames.contains(STORE_CREDENTIALS)) {
                const cs = idb.createObjectStore(STORE_CREDENTIALS, { keyPath: 'id' });
                cs.createIndex('issuedAt', 'issuedAt');
            }
            if (!idb.objectStoreNames.contains(STORE_ACTIVITY)) {
                const as = idb.createObjectStore(STORE_ACTIVITY, { keyPath: 'id', autoIncrement: true });
                as.createIndex('timestamp', 'timestamp');
            }
            if (!idb.objectStoreNames.contains(STORE_GRANTS)) idb.createObjectStore(STORE_GRANTS, { keyPath: 'id' });
        };
        request.onsuccess = (e) => {
            db = (e.target as IDBOpenDBRequest).result;
            resolve(db);
        };
        request.onerror = (e) => reject((e.target as IDBOpenDBRequest).error);
    });
}

async function dbPut(storeName: string, item: unknown): Promise<void> {
    const d = await openDb();
    return new Promise((resolve, reject) => {
        const tx = d.transaction(storeName, 'readwrite');
        tx.objectStore(storeName).put(item);
        tx.oncomplete = () => resolve();
        tx.onerror = tx.onabort = () => reject(tx.error);
    });
}

async function dbGet<T>(storeName: string, key: string | number): Promise<T | undefined> {
    const d = await openDb();
    return new Promise((resolve, reject) => {
        const tx = d.transaction(storeName, 'readonly');
        const req = tx.objectStore(storeName).get(key);
        req.onsuccess = () => resolve(req.result as T | undefined);
        req.onerror = (e) => reject((e.target as IDBRequest).error);
    });
}

async function dbGetAll<T>(storeName: string): Promise<T[]> {
    const d = await openDb();
    return new Promise((resolve, reject) => {
        const tx = d.transaction(storeName, 'readonly');
        const req = tx.objectStore(storeName).getAll();
        req.onsuccess = () => resolve((req.result || []) as T[]);
        req.onerror = (e) => reject((e.target as IDBRequest).error);
    });
}

async function dbDelete(storeName: string, key: string | number): Promise<void> {
    const d = await openDb();
    return new Promise((resolve, reject) => {
        const tx = d.transaction(storeName, 'readwrite');
        tx.objectStore(storeName).delete(key);
        tx.oncomplete = () => resolve();
        tx.onerror = tx.onabort = () => reject(tx.error);
    });
}

// --- Typed helpers ---

export async function saveCredential(cred: StoredCredential): Promise<void> {
    return dbPut(STORE_CREDENTIALS, cred);
}

export async function getCredential(id: string): Promise<StoredCredential | undefined> {
    return dbGet<StoredCredential>(STORE_CREDENTIALS, id);
}

export async function getAllCredentials(): Promise<StoredCredential[]> {
    return dbGetAll<StoredCredential>(STORE_CREDENTIALS);
}

export async function saveGrant(grant: Grant): Promise<void> {
    return dbPut(STORE_GRANTS, grant);
}

export async function getGrant(id: string | undefined): Promise<Grant | undefined> {
    return id ? dbGet<Grant>(STORE_GRANTS, id) : undefined;
}

export async function deleteGrant(id: string): Promise<void> {
    return dbDelete(STORE_GRANTS, id);
}

/** Forgets the keys of the issuances that did not end. keep is the one in course. */
export async function cleanGrants(keep?: string): Promise<void> {
    const used = new Set([keep, ...(await getAllCredentials()).map(c => c.grantId)]);
    for (const { id } of await dbGetAll<Grant>(STORE_GRANTS)) {
        if (!used.has(id)) await deleteGrant(id);
    }
}

/** Deletes every credential, key and operation of this wallet (ARF 3.0, WIAM_13). */
export async function eraseAll(): Promise<void> {
    const d = await openDb();
    const stores = [STORE_CREDENTIALS, STORE_ACTIVITY, STORE_GRANTS];
    return new Promise((resolve, reject) => {
        const tx = d.transaction(stores, 'readwrite');
        for (const store of stores) tx.objectStore(store).clear();
        tx.oncomplete = () => resolve();
        tx.onerror = tx.onabort = () => reject(tx.error);
    });
}

export async function deleteCredentialById(id: string): Promise<void> {
    return dbDelete(STORE_CREDENTIALS, id);
}

/**
 * Delete a credential of the wallet. It stays between the person and the
 * wallet: nobody else is told (ARF 3.0, PAD_03).
 */
export async function removeCredential(cred: StoredCredential, name: string): Promise<void> {
    await deleteCredentialById(cred.id);
    await logActivity('Credential deleted', name, cred.issuerName || cred.issuer, 'deleted', undefined, deletion(cred));
}

/**
 * Remove what earlier versions kept with each credential to notify the issuer:
 * the access token and the notification id. Runs when the wallet starts.
 */
export async function forgetIssuanceTokens(): Promise<void> {
    for (const cred of await getAllCredentials()) {
        const { accessToken, tokenType, ...kept } = cred as StoredCredential & Record<string, unknown>;
        const { notificationId, notificationEndpoint, ...metadata } = (cred.metadata ?? {}) as StoredCredential['metadata'] & Record<string, unknown>;
        if ([accessToken, tokenType, notificationId, notificationEndpoint].every(v => v === undefined)) continue;
        await saveCredential({ ...kept, metadata } as StoredCredential);
    }
}

/** Keeps that a credential is revoked. False when it was known, or it is no longer here. */
export async function markRevoked(id: string): Promise<boolean> {
    // One transaction: two screens can read the same status at the same time.
    const d = await openDb();
    return new Promise((resolve, reject) => {
        const tx = d.transaction(STORE_CREDENTIALS, 'readwrite');
        const store = tx.objectStore(STORE_CREDENTIALS);
        const read = store.get(id) as IDBRequest<StoredCredential | undefined>;
        let isNew = false;
        read.onsuccess = () => {
            if (!read.result || read.result.revoked) return;
            isNew = true;
            store.put({ ...read.result, revoked: true });
        };
        tx.oncomplete = () => resolve(isNew);
        tx.onerror = tx.onabort = () => reject(tx.error);
    });
}

export async function logActivity(
    action: string,
    credentialName: string,
    issuerOrVerifier: string,
    type: ActivityEntry['type'],
    details?: string,
    transaction?: Transaction,
): Promise<void> {
    const entry: Omit<ActivityEntry, 'id'> = {
        action,
        credentialName,
        issuerOrVerifier,
        type,
        timestamp: Date.now(),
        details: details ?? null,
        ...(transaction ? { transaction } : {}),
    };
    return dbPut(STORE_ACTIVITY, entry);
}

export async function getAllActivity(): Promise<ActivityEntry[]> {
    return dbGetAll<ActivityEntry>(STORE_ACTIVITY);
}

/** Puts an operation of another wallet in this one. */
export async function restoreActivity(entry: Omit<ActivityEntry, 'id'>): Promise<void> {
    return dbPut(STORE_ACTIVITY, entry);
}

export async function deleteActivity(id: number): Promise<void> {
    return dbDelete(STORE_ACTIVITY, id);
}
