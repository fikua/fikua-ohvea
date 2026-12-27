// Whether a stored credential can still be used: its dates, and the status list
// that it points to (Token Status List; ARF 3.0, VCR_19).
import { verifyWithX5c } from './received';
import { parseMdoc } from './mdoc';
import type { StoredCredential } from './types';
import { base64urlDecode, base64urlDecodeJson } from './utils';

/** unknown: the credential has a status and the wallet could not read it. */
export type Status = 'valid' | 'expired' | 'revoked' | 'suspended' | 'unknown';

interface List { bits: number; bytes: Uint8Array; until: number }
const lists = new Map<string, List>();
const reading = new Map<string, Promise<List>>();

/** A list of a million credentials takes less. A larger one could stop the wallet. */
const MAX_LIST_BYTES = 16 * 1024 * 1024;

/** Without a ttl, how long the wallet uses a list. */
const DEFAULT_TTL_S = 3600;

/** What the wallet knows without the network. */
export function knownStatus(c: StoredCredential, now = new Date()): Status {
    if (c.revoked) return 'revoked'; // there is no way back (VCR_04)
    const until = c.metadata?.expiresAt ? Date.parse(c.metadata.expiresAt) : Infinity;
    if (until <= now.getTime()) return 'expired';
    return statusOf(c) === undefined ? 'valid' : 'unknown';
}

export async function currentStatus(c: StoredCredential, now = new Date()): Promise<Status> {
    const known = knownStatus(c, now);
    if (known !== 'unknown') return known;
    try {
        const { uri, idx } = statusListOf(c);
        return await statusInList(uri, idx, now);
    } catch (e) {
        console.warn('Status list not available:', e);
        return 'unknown';
    }
}

/** The status of one entry of a list. Throws when the list cannot be read. */
export async function statusInList(uri: string, idx: number, now = new Date()): Promise<Status> {
    const { bits, bytes } = await readList(uri, now);
    const byte = bytes[Math.floor(idx * bits / 8)];
    if (byte === undefined) return 'unknown';
    const value = (byte >> (idx * bits % 8)) & ((1 << bits) - 1);
    return value === 0 ? 'valid' : value === 1 ? 'revoked' : value === 2 ? 'suspended' : 'unknown';
}

// Several credentials can point to one list: it is asked for once, so the
// issuer does not learn how many the person has.
function readList(uri: string, now: Date): Promise<List> {
    const cached = lists.get(uri);
    if (cached && now.getTime() < cached.until) return Promise.resolve(cached);
    let answer = reading.get(uri);
    if (!answer) {
        answer = downloadList(uri, now).finally(() => reading.delete(uri));
        reading.set(uri, answer);
    }
    return answer;
}

async function readAtMost(body: ReadableStream<Uint8Array>, max: number): Promise<Uint8Array<ArrayBuffer>> {
    const parts: Uint8Array[] = [];
    let size = 0;
    const reader = body.getReader();
    for (let r = await reader.read(); !r.done; r = await reader.read()) {
        size += r.value.length;
        if (size > max) {
            await reader.cancel();
            throw new Error('the list is too large');
        }
        parts.push(r.value);
    }
    const all = new Uint8Array(size);
    let at = 0;
    for (const part of parts) {
        all.set(part, at);
        at += part.length;
    }
    return all;
}

async function downloadList(uri: string, now: Date): Promise<List> {
    if (new URL(uri).protocol !== 'https:') throw new Error('the address is not https');
    const res = await fetch(uri, {
        headers: { Accept: 'application/statuslist+jwt' },
        signal: AbortSignal.timeout(5000), // the person may be waiting to share
    });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const text = new TextDecoder().decode(await readAtMost(res.body!, MAX_LIST_BYTES));
    const token = await verifyWithX5c(text.trim(), ['statuslist+jwt'], now);
    const { bits, lst } = token.status_list as { bits: number; lst: string };
    if (token.sub !== uri) throw new Error('it is another list');
    if (typeof token.exp === 'number' && token.exp * 1000 <= now.getTime()) throw new Error('it has expired');
    if (![1, 2, 4, 8].includes(bits)) throw new Error('unknown bits');
    const zlib = new Response(new Uint8Array(base64urlDecode(lst))).body!.pipeThrough(new DecompressionStream('deflate'));
    const list = {
        bits,
        bytes: await readAtMost(zlib, MAX_LIST_BYTES),
        until: Math.min(
            now.getTime() + (typeof token.ttl === 'number' ? token.ttl : DEFAULT_TTL_S) * 1000,
            typeof token.exp === 'number' ? token.exp * 1000 : Infinity),
    };
    lists.set(uri, list);
    return list;
}

/** The status member of a credential. Without one, only its dates count. */
const statusOf = (c: StoredCredential): unknown => c.format === 'mso_mdoc'
    ? parseMdoc(c.rawSdJwt).status
    : base64urlDecodeJson(c.rawSdJwt.split('.')[1]).status;

/** The entry of a credential in a status list. Throws when its status is of another kind. */
function statusListOf(c: StoredCredential): { uri: string; idx: number } {
    const list = (statusOf(c) as { status_list?: { uri?: unknown; idx?: unknown } } | null)?.status_list;
    if (typeof list?.uri !== 'string' || !Number.isInteger(list.idx) || (list.idx as number) < 0) {
        throw new Error('a status that the wallet does not know');
    }
    return { uri: list.uri, idx: list.idx as number };
}

/** Forgets the downloaded lists. For the tests. */
export function forgetStatusLists(): void { lists.clear(); reading.clear(); }
