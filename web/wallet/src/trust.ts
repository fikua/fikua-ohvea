// Who may ask this wallet for data: the relying parties whose access
// certificate a CA of the trusted list of access certificate providers issued
// (ARF 3.0 RPA_01 to RPA_04). The list is a LoTE (ETSI TS 119 602) signed by
// the scheme operator, whose certificate is built in.
import 'reflect-metadata'; // @peculiar/x509 needs it before its own import
import {
    BasicConstraintsExtension, KeyUsageFlags, KeyUsagesExtension, X509Certificate,
} from '@peculiar/x509';
import { compactVerify, importX509 } from 'jose';
import { ACCESS_CA_LIST_URL } from './constants';
import { sha256 } from './crypto';
import { base64urlEncode } from './utils';
import { LIST_SIGNER_PEM } from './list-signer';

const LIST_MAX_AGE_MS = 60 * 60 * 1000;

// The critical extensions this module checks, or that do not limit the use
// of an access certificate. Any other one refuses the certificate (RFC 5280
// §4.2).
const KNOWN_CRITICAL = new Set([
    '2.5.29.15', // key usage
    '2.5.29.17', // subject alternative name
    '2.5.29.19', // basic constraints
    '2.5.29.32', // certificate policies
]);

/** The relying party, as its access certificate names it. */
export interface Verifier {
    name: string;
    organization: string;
}

/** The request cannot be tied to a trusted relying party (RPA_05). */
export class UntrustedVerifierError extends Error {
    constructor(reason: string) {
        super(reason);
        this.name = 'UntrustedVerifierError';
    }
}

/**
 * Checks the access certificate chain (x5c: base64 DER, leaf first) of a
 * request against the trusted list, and that clientId is the hash of the leaf
 * (HAIP §5, x509_hash). Throws UntrustedVerifierError when any check fails,
 * also when the list is not available.
 */
export async function checkVerifier(
    x5c: string[], clientId: string, now = new Date(), signerPem = LIST_SIGNER_PEM,
): Promise<Verifier> {
    let chain: X509Certificate[];
    try {
        chain = x5c.map(der => new X509Certificate(der));
    } catch {
        throw new UntrustedVerifierError('The access certificate is malformed');
    }
    const leaf = chain[0];
    const hash = base64urlEncode(await sha256(new Uint8Array(leaf.rawData)));
    if (clientId !== 'x509_hash:' + hash) {
        throw new UntrustedVerifierError('client_id is not the hash of the access certificate');
    }

    const usages = leaf.getExtension(KeyUsagesExtension)?.usages ?? 0;
    if (!(usages & KeyUsageFlags.digitalSignature)) {
        throw new UntrustedVerifierError('The access certificate is not for signatures');
    }
    let anchors: X509Certificate[];
    try {
        anchors = await accessCAs(now, signerPem);
    } catch (e) {
        throw new UntrustedVerifierError(
            'The trusted list of access certificates is not available: ' + (e instanceof Error ? e.message : e));
    }
    if (!await reachesAnchor(chain, anchors, now)) {
        throw new UntrustedVerifierError('No CA of the trusted list issued the access certificate');
    }

    const field = (name: string) => leaf.subjectName.getField(name)[0] ?? '';
    const organization = field('O');
    return { name: field('CN') || organization, organization };
}

/** Follows the chain from the leaf until a CA of the list issued a certificate. */
async function reachesAnchor(chain: X509Certificate[], anchors: X509Certificate[], now: Date): Promise<boolean> {
    for (let i = 0; i < chain.length; i++) {
        const cert = chain[i];
        if (!isUsable(cert, now)) return false;
        for (const anchor of anchors) {
            if (isUsable(anchor, now) && await issued(anchor, cert, i)) return true;
        }
        const next = chain[i + 1];
        if (!next || !await issued(next, cert, i)) return false;
    }
    return false;
}

function isUsable(cert: X509Certificate, now: Date): boolean {
    return cert.notBefore <= now && now <= cert.notAfter
        && cert.extensions.every(e => !e.critical || KNOWN_CRITICAL.has(e.type));
}

/** Whether ca issued cert, with casBelow CA certificates between ca and the leaf. */
async function issued(ca: X509Certificate, cert: X509Certificate, casBelow: number): Promise<boolean> {
    const constraints = ca.getExtension(BasicConstraintsExtension);
    if (!constraints?.ca || (constraints.pathLength ?? Infinity) < casBelow) return false;
    const usages = ca.getExtension(KeyUsagesExtension);
    if (usages && !(usages.usages & KeyUsageFlags.keyCertSign)) return false;
    return cert.issuer === ca.subject && cert.verify({ publicKey: ca, signatureOnly: true });
}

// =========================================================================
// The trusted list
// =========================================================================

interface LoteDocument {
    LoTE: {
        ListAndSchemeInformation: { NextUpdate: string };
        TrustedEntitiesList?: {
            TrustedEntityServices: {
                ServiceInformation: {
                    ServiceTypeIdentifier: string;
                    ServiceDigitalIdentity?: { X509Certificates?: { val: string }[] };
                };
            }[];
        }[];
    };
}

let cached: { anchors: X509Certificate[]; until: number } | null = null;

/** Forgets the downloaded list. For the tests. */
export function forgetTrustedList(): void { cached = null; }

async function accessCAs(now: Date, signerPem: string): Promise<X509Certificate[]> {
    if (cached && now.getTime() < cached.until) return cached.anchors;
    const res = await fetch(ACCESS_CA_LIST_URL, { headers: { Accept: 'application/jose' } });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const { anchors, nextUpdate } = await parseList((await res.text()).trim(), signerPem, now);
    cached = { anchors, until: Math.min(now.getTime() + LIST_MAX_AGE_MS, nextUpdate) };
    return anchors;
}

/** Verifies the list with the built-in certificate, never with the one it brings. */
async function parseList(
    jws: string, signerPem: string, now: Date,
): Promise<{ anchors: X509Certificate[]; nextUpdate: number }> {
    const signer = new X509Certificate(signerPem);
    if (now < signer.notBefore || now > signer.notAfter) throw new Error('its signer certificate is not valid now');
    const { payload } = await compactVerify(jws, await importX509(signerPem, 'ES256'), { algorithms: ['ES256'] });
    const { LoTE } = JSON.parse(new TextDecoder().decode(payload)) as LoteDocument;

    const nextUpdate = Date.parse(LoTE.ListAndSchemeInformation.NextUpdate);
    if (Number.isNaN(nextUpdate) || now.getTime() >= nextUpdate) throw new Error('it has expired');
    const anchors = (LoTE.TrustedEntitiesList ?? [])
        .flatMap(entity => entity.TrustedEntityServices.map(s => s.ServiceInformation))
        .filter(service => service.ServiceTypeIdentifier.endsWith('/Issuance'))
        .flatMap(service => service.ServiceDigitalIdentity?.X509Certificates ?? [])
        .map(c => new X509Certificate(c.val));
    return { anchors, nextUpdate };
}
