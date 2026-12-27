// The proof that a certificate is in a transparency log: a Signed Certificate
// Timestamp inside the certificate (RFC 6962 §3.2 and §3.3; ARF 3.0, CT_05).
import type { X509Certificate } from '@peculiar/x509';
import { sha256 } from './crypto';

const SCT_LIST = '1.3.6.1.4.1.11129.2.4.2';
const ES256 = { name: 'ECDSA', namedCurve: 'P-256' };

interface Tlv { tag: number; start: number; body: number; end: number }

/** The DER element at offset start. */
function tlv(der: Uint8Array, start: number): Tlv {
    let body = start + 2;
    let length = der[start + 1];
    if (length & 0x80) {
        const count = length & 0x7f;
        length = 0;
        for (let i = 0; i < count; i++) length = length * 256 + der[body++];
    }
    const end = body + length;
    if (!(end <= der.length)) throw new Error('DER element out of its limits');
    return { tag: der[start], start, body, end };
}

function children(der: Uint8Array, parent: Tlv): Tlv[] {
    const out: Tlv[] = [];
    for (let at = parent.body; at < parent.end; at = out[out.length - 1].end) out.push(tlv(der, at));
    return out;
}

function wrap(tag: number, ...parts: Uint8Array[]): Uint8Array {
    const size = parts.reduce((n, p) => n + p.length, 0);
    const length = size < 128 ? [size] : size < 256 ? [0x81, size] : size < 65536 ? [0x82, size >> 8, size & 255]
        : [0x83, size >> 16, (size >> 8) & 255, size & 255];
    return concat(new Uint8Array([tag, ...length]), ...parts);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
    const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
    let at = 0;
    for (const p of parts) { out.set(p, at); at += p.length; }
    return out;
}

const OID_SCT = new Uint8Array([0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x04, 0x02]);

/** The TBSCertificate without the list of timestamps: what the log signed. */
export function withoutScts(certificate: Uint8Array): Uint8Array {
    const [tbs] = children(certificate, tlv(certificate, 0));
    const parts = children(certificate, tbs).map(field => {
        if (field.tag !== 0xa3) return certificate.slice(field.start, field.end);
        const [list] = children(certificate, field);
        const kept = children(certificate, list)
            .filter(e => !OID_SCT.every((b, i) => certificate[e.body + i] === b))
            .map(e => certificate.slice(e.start, e.end));
        return kept.length > 0 ? wrap(0xa3, wrap(0x30, ...kept)) : new Uint8Array();
    });
    return wrap(0x30, ...parts);
}

const u16 = (b: Uint8Array, at: number) => b[at] * 256 + b[at + 1];

/** Whether one of the logs (SPKI, base64) signed a timestamp for the certificate, not after now. */
export async function hasValidSct(cert: X509Certificate, issuer: X509Certificate, logKeys: string[], now: Date): Promise<boolean> {
    const extension = cert.getExtension(SCT_LIST);
    if (!extension) return false;
    try {
        const der = new Uint8Array(extension.value);
        const list = der.slice(tlv(der, 0).body); // an OCTET STRING inside the extension
        const issuerKeyHash = await sha256(new Uint8Array(issuer.publicKey.rawData));
        const tbs = withoutScts(new Uint8Array(cert.rawData));
        const logs = await Promise.all(logKeys.map(async key => {
            const spki = Uint8Array.from(atob(key), c => c.charCodeAt(0));
            return { id: await sha256(spki), key: await crypto.subtle.importKey('spki', spki, ES256, false, ['verify']) };
        }));
        for (let at = 2; at + 2 <= 2 + u16(list, 0);) {
            const size = u16(list, at);
            const sct = list.slice(at + 2, at + 2 + size);
            at += 2 + size;
            if (await isValid(sct, logs, issuerKeyHash, tbs, now)) return true;
        }
    } catch (e) {
        console.warn('Timestamps of the certificate not readable:', e);
    }
    return false;
}

async function isValid(
    sct: Uint8Array, logs: { id: Uint8Array; key: CryptoKey }[], issuerKeyHash: Uint8Array, tbs: Uint8Array, now: Date,
): Promise<boolean> {
    if (sct[0] !== 0) return false; // v1
    const log = logs.find(l => l.id.every((b, i) => b === sct[1 + i]));
    const time = sct.slice(33, 41);
    const extensions = sct.slice(41, 43 + u16(sct, 41));
    const signature = sct.slice(41 + extensions.length);
    // 4, 3: ECDSA with SHA-256.
    if (!log || signature[0] !== 4 || signature[1] !== 3) return false;
    if (Number(new DataView(time.buffer).getBigUint64(0)) > now.getTime()) return false;
    const signed = concat(new Uint8Array([0, 0]), time, new Uint8Array([0, 1]), issuerKeyHash,
        new Uint8Array([tbs.length >> 16, (tbs.length >> 8) & 255, tbs.length & 255]), tbs, extensions);
    return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, log.key,
        rawSignature(signature.slice(4, 4 + u16(signature, 2))) as Uint8Array<ArrayBuffer>, signed as Uint8Array<ArrayBuffer>);
}

/** r and s of a DER signature, with 32 bytes each. */
function rawSignature(der: Uint8Array): Uint8Array {
    return concat(...children(der, tlv(der, 0)).map(n => {
        const digits = der.slice(n.body, n.end);
        const start = Math.max(digits.length - 32, 0);
        return concat(new Uint8Array(Math.max(32 - digits.length, 0)), digits.slice(start));
    }));
}
