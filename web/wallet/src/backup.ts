// The files that the person takes out of the wallet: the activity, and what
// another wallet needs to ask for the same credentials (EC TS10 v1.1 §4 and §5).
// Both are a JWE with a password. No file has a key or a value of the person.
import { CompactEncrypt, compactDecrypt } from 'jose';
import { transactionOf, type Identifier, type Transaction } from './history';
import type { Msg } from './i18n';
import type { ActivityEntry, StoredCredential } from './types';

/** OWASP asks for 600,000 with HMAC-SHA-256. */
const ITERATIONS = 600_000;
export const MIN_PASSWORD = 12;

export interface CredentialInfo {
    credentialIdentifier: string;
    format: string;
    issuerName: string;
    issuerIdentifier?: Identifier;
    issuerType?: string;
    /** The Credential Issuer: where another wallet asks for it. */
    supplyPointURL: string;
}

export interface MigrationData {
    transactionLog: Transaction[];
    listOfCredentials: CredentialInfo[];
    nonDeviceBoundCredentials: { format: string; credential: string }[];
}

const bytes = (text: string) => Uint8Array.from(new TextEncoder().encode(text));

async function seal(content: unknown, password: string): Promise<string> {
    if (password.length < MIN_PASSWORD) throw new Error('The password needs 12 characters or more.' satisfies Msg);
    return new CompactEncrypt(bytes(JSON.stringify(content)))
        .setProtectedHeader({ alg: 'PBES2-HS256+A128KW', enc: 'A128GCM' })
        .setKeyManagementParameters({ p2c: ITERATIONS })
        .encrypt(bytes(password));
}

export const exportActivity = (entries: ActivityEntry[], password: string): Promise<string> =>
    seal({ TransactionLog: entries.map(transactionOf) }, password);

export function migrationData(entries: ActivityEntry[], credentials: StoredCredential[]): MigrationData {
    return {
        transactionLog: entries.map(transactionOf),
        listOfCredentials: credentials.map(c => ({
            credentialIdentifier: c.vct, format: c.format, issuerName: c.provider?.name ?? c.issuerName,
            ...(c.provider ? {
                issuerIdentifier: { type: 'http://data.europa.eu/eudi/id/EUID', identifier: c.provider.identifier }, issuerType: c.provider.type,
            } : {}),
            supplyPointURL: c.issuer,
        })),
        nonDeviceBoundCredentials: [], // every credential of this wallet has a key
    };
}

export const exportWallet = (entries: ActivityEntry[], credentials: StoredCredential[], password: string): Promise<string> =>
    seal(migrationData(entries, credentials), password);

/** Opens the file of another wallet. PIDs go first: another issuer can ask for one (Mig_07). */
export async function openMigration(file: string, password: string): Promise<MigrationData> {
    let data: MigrationData;
    try {
        const { plaintext } = await compactDecrypt(file.trim(), bytes(password), {
            keyManagementAlgorithms: ['PBES2-HS256+A128KW'], contentEncryptionAlgorithms: ['A128GCM'], maxPBES2Count: 2_000_000,
        });
        data = JSON.parse(new TextDecoder().decode(plaintext)) as MigrationData;
    } catch {
        throw new Error('The file or the password is not correct.' satisfies Msg);
    }
    const { listOfCredentials, transactionLog } = data;
    const correct = Array.isArray(transactionLog) && transactionLog.every(t => typeof t?.transactionType === 'string' && !Number.isNaN(Date.parse(t.time)))
        && Array.isArray(listOfCredentials) && listOfCredentials.every(c => typeof c?.credentialIdentifier === 'string'
            && typeof c.format === 'string' && /^https:\/\//.test(c.supplyPointURL));
    if (!correct) throw new Error('The file or the password is not correct.' satisfies Msg);
    const isPid = (c: CredentialInfo) => c.issuerType === 'PIDProvider' || /pid/i.test(c.credentialIdentifier);
    return { ...data, listOfCredentials: [...listOfCredentials].sort((a, b) => Number(isPid(b)) - Number(isPid(a))) };
}

const TYPES: Partial<Record<Transaction['transactionType'], ActivityEntry['type']>> = {
    Presentation: 'presented', CredentialIssuance: 'issued', CredentialReissuance: 'issued', CredentialDeletion: 'deleted',
};

const ACTIONS: Partial<Record<Transaction['transactionType'], Msg>> = {
    Presentation: 'Credential presented', CredentialIssuance: 'Credential received', CredentialReissuance: 'Credential renewed',
    CredentialDeletion: 'Credential deleted', DataDeletionRequest: 'Asked to delete data', DPAReport: 'Request reported',
};

/** An operation of the other wallet, as an entry of this one. */
export function entryOf(t: Transaction): Omit<ActivityEntry, 'id'> {
    const done = t.transactionResult === 'Completed';
    const types = [t.listOfClaimsRequested?.map(c => c.credentialIdentifier), t.credentialIdentifier].flat(2).filter(Boolean);
    return {
        action: ACTIONS[t.transactionType] ?? t.description ?? t.transactionType, credentialName: types.join(', '),
        issuerOrVerifier: t.interactingPartyName ?? t.credentialIssuerName ?? '', type: done ? TYPES[t.transactionType] ?? 'request' : 'failed',
        timestamp: Date.parse(t.time + (/Z|[+-]\d\d:\d\d$/.test(t.time) ? '' : 'Z')), details: t.reasonOfNoncompletion ?? null, transaction: t,
    };
}
