// Who this wallet trusts: the relying parties and the issuers whose access
// certificate a CA of the trusted list issued (ARF 3.0 RPA_01 to RPA_04,
// ISSU_24, ISSU_34), the signers of registration certificates (RPRC_17), and
// the providers of each type of credential (ISSU_07, ISSU_09). Each list is a
// LoTE (ETSI TS 119 602) signed by the scheme operator, whose certificate is
// built in.
import 'reflect-metadata'; // @peculiar/x509 needs it before its own import
import {
    BasicConstraintsExtension, CRLDistributionPointsExtension, KeyUsageFlags, KeyUsagesExtension,
    SubjectAlternativeNameExtension, X509Certificate, X509Crl,
} from '@peculiar/x509';
import { compactVerify, importX509 } from 'jose';
import { ACCESS_CA_LIST_URL, CATALOGUE_URL, CT_LOG_KEYS } from './constants';
import { sha256 } from './crypto';
import type { Msg } from './i18n';
import { base64urlEncode } from './utils';
import { LIST_SIGNER_PEM } from './list-signer';
import { hasValidSct } from './sct';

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

/** A relying party or an issuer, as its access certificate names it. */
export interface Party {
    name: string;
    organization: string;
    /** organizationIdentifier: the one of the register. */
    identifier: string;
    country: string;
    /** The service in the register, when the certificate says it. */
    service: string;
    /** What the wallet could not check: the person has to accept it. */
    warnings: Msg[];
}

export type Verifier = Party;

/** The request cannot be tied to a trusted relying party (RPA_05). */
export class UntrustedVerifierError extends Error {
    constructor(reason: string) {
        super(reason);
        this.name = 'UntrustedVerifierError';
    }
}

const parseChain = (x5c: string[]): X509Certificate[] => {
    try {
        return x5c.map(der => new X509Certificate(der));
    } catch {
        throw new UntrustedVerifierError('The access certificate is malformed');
    }
};

/**
 * Checks the access certificate chain (x5c: base64 DER, leaf first) of a
 * request against the trusted list, and that clientId is the hash of the leaf
 * (HAIP §5, x509_hash). Throws UntrustedVerifierError when any check fails,
 * also when the list is not available.
 */
export async function checkVerifier(
    x5c: string[], clientId: string, now = new Date(), signerPem = LIST_SIGNER_PEM,
): Promise<Verifier> {
    const chain = parseChain(x5c);
    const hash = base64urlEncode(await sha256(new Uint8Array(chain[0].rawData)));
    if (clientId !== 'x509_hash:' + hash) {
        throw new UntrustedVerifierError('client_id is not the hash of the access certificate');
    }
    return checkAccess(chain, now, signerPem);
}

/** The same for the access certificate of an issuer, which names its host. */
export async function checkIssuerAccess(
    x5c: string[], issuerUrl: string, now = new Date(), signerPem = LIST_SIGNER_PEM,
): Promise<Party> {
    const chain = parseChain(x5c);
    if (chain.length === 0) throw new UntrustedVerifierError('No access certificate');
    const names = chain[0].getExtension(SubjectAlternativeNameExtension)?.names.items ?? [];
    if (!names.some(n => n.type === 'dns' && n.value.toLowerCase() === new URL(issuerUrl).hostname)) {
        throw new UntrustedVerifierError('The access certificate is not of this issuer');
    }
    return checkAccess(chain, now, signerPem);
}

async function checkAccess(chain: X509Certificate[], now: Date, signerPem: string): Promise<Party> {
    const leaf = chain[0];
    const usages = leaf.getExtension(KeyUsagesExtension)?.usages ?? 0;
    if (!(usages & KeyUsageFlags.digitalSignature)) {
        throw new UntrustedVerifierError('The access certificate is not for signatures');
    }
    let anchors: X509Certificate[];
    try {
        anchors = (await listAt(ACCESS_CA_LIST_URL, now, signerPem)).flatMap(p => p.issuance);
    } catch (e) {
        throw new UntrustedVerifierError(
            'The trusted list of access certificates is not available: ' + (e instanceof Error ? e.message : e));
    }
    const path = await pathTo(chain, anchors, now);
    if (!path) throw new UntrustedVerifierError('No CA of the trusted list issued the access certificate');

    const warnings: Msg[] = [];
    if (!await isNotRevoked(path, now)) {
        warnings.push(REVOCATION_UNKNOWN);
    }
    if (CT_LOG_KEYS.length > 0 && !await hasValidSct(path[0], path[1], CT_LOG_KEYS, now)) {
        warnings.push('The certificate of this service is not in the public log of certificates.');
    }
    const field = (name: string) => leaf.subjectName.getField(name)[0] ?? '';
    const organization = field('O');
    return {
        name: field('CN') || organization, organization, identifier: field('2.5.4.97'), country: field('C'),
        service: serviceOf(leaf), warnings,
    };
}

/** …/wrp/<identifier>/services/<service>: the entry of the register, in the certificate. */
function serviceOf(leaf: X509Certificate): string {
    for (const { type, value } of leaf.getExtension(SubjectAlternativeNameExtension)?.names.items ?? []) {
        const found = type === 'url' && /\/wrp\/[^/]+\/services\/([^/?#]+)$/.exec(value);
        if (found) return decodeURIComponent(found[1]);
    }
    return '';
}

/** The list of revoked certificates could not be read. */
export const REVOCATION_UNKNOWN: Msg = 'The wallet could not check that the certificate of this service is still valid.';

/**
 * Reads the CRL of each certificate below the CA of the list. False when one is
 * not available. Throws when a certificate is revoked.
 */
async function isNotRevoked(path: X509Certificate[], now: Date): Promise<boolean> {
    let known = true;
    for (let i = 0; i + 1 < path.length; i++) {
        const points = path[i].getExtension(CRLDistributionPointsExtension)?.distributionPoints ?? [];
        const url = points.flatMap(p => p.distributionPoint?.fullName ?? []).map(n => n.uniformResourceIdentifier).find(Boolean);
        if (!url) { known = false; continue; }
        let revoked;
        try {
            revoked = (await crlAt(url, path[i + 1], now)).findRevoked(path[i]);
        } catch (e) {
            console.warn('CRL not available:', e);
            known = false;
            continue;
        }
        if (revoked) throw new UntrustedVerifierError('The access certificate is revoked');
    }
    return known;
}

const crls = new Map<string, { crl: X509Crl; until: number }>();

async function crlAt(url: string, ca: X509Certificate, now: Date): Promise<X509Crl> {
    const cached = crls.get(url);
    if (cached && now.getTime() < cached.until) return cached.crl;
    // A certificate names its CRL with http. A page with https can only read https.
    const res = await fetch(url.replace(/^http:/, 'https:'), { signal: AbortSignal.timeout(5000) });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const crl = new X509Crl(await res.arrayBuffer());
    if (crl.issuer !== ca.subject || !await crl.verify({ publicKey: ca })) throw new Error('not signed by the CA');
    if (crl.thisUpdate > now || !crl.nextUpdate || crl.nextUpdate <= now) throw new Error('not in force');
    crls.set(url, { crl, until: Math.min(now.getTime() + LIST_MAX_AGE_MS, crl.nextUpdate.getTime()) });
    return crl;
}

/** The chain from the leaf to a certificate of the list, this one included. Null: there is none. */
async function pathTo(chain: X509Certificate[], anchors: X509Certificate[], now: Date): Promise<X509Certificate[] | null> {
    for (let i = 0; i < chain.length; i++) {
        const cert = chain[i];
        if (!isUsable(cert, now)) return null;
        for (const anchor of anchors) {
            if (isUsable(anchor, now) && await issued(anchor, cert, i)) return [...chain.slice(0, i + 1), anchor];
        }
        const next = chain[i + 1];
        if (!next || !await issued(next, cert, i)) return null;
    }
    return null;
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
// The signers of the lists: credentials and registration certificates
// =========================================================================

/** The list does not name the signer. */
export class NotListedError extends Error {}

/** The wallet cannot check this kind of list: a qualified attestation (ETSI TS 119 612). */
export class UnknownListError extends Error {}

/**
 * The provider of a list that chain (DER, leaf first) belongs to. The list can
 * name the signer itself or the CA of its certificate.
 */
export async function findProvider(
    listUrl: string, chain: X509Certificate[], now = new Date(), signerPem = LIST_SIGNER_PEM,
): Promise<string> {
    for (const provider of await listAt(listUrl, now, signerPem)) {
        const named = provider.issuance.some(c => c.equal(chain[0]));
        if (named ? isUsable(chain[0], now) : await pathTo(chain, provider.issuance, now)) return provider.name;
    }
    throw new NotListedError('The signer is not in the trusted list');
}

/** The provider that signed a credential of this type, from the list that the catalogue names. */
export async function findIssuer(
    type: string, chain: (string | Uint8Array<ArrayBuffer>)[], now = new Date(), signerPem = LIST_SIGNER_PEM,
): Promise<string> {
    const certs = chain.map(der => new X509Certificate(der));
    const authorities = (await catalogue(now)).get(type) ?? [];
    if (authorities.length === 0) throw new NotListedError('The catalogue has no list for ' + type);
    let failure: unknown;
    for (const { url, lote } of authorities) {
        try {
            if (!lote) throw new UnknownListError(url);
            return await findProvider(url, certs, now, signerPem);
        } catch (e) {
            if (!failure || !(e instanceof NotListedError)) failure = e;
        }
    }
    throw failure;
}

interface Scheme {
    scheme: {
        trustedAuthorities?: { frameworkType: string; value: string; isLoTE?: boolean }[];
        schemas?: { typeIdentifier: string }[];
    };
}

let types: { byType: Map<string, { url: string; lote: boolean }[]>; until: number } | null = null;

async function catalogue(now: Date): Promise<Map<string, { url: string; lote: boolean }[]>> {
    if (types && now.getTime() < types.until) return types.byType;
    const res = await fetch(CATALOGUE_URL);
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const byType = new Map<string, { url: string; lote: boolean }[]>();
    for (const { scheme } of await res.json() as Scheme[]) {
        const lists = (scheme.trustedAuthorities ?? []).filter(a => a.frameworkType === 'etsi_tl')
            .map(a => ({ url: a.value, lote: a.isLoTE === true }));
        for (const { typeIdentifier } of scheme.schemas ?? []) {
            byType.set(typeIdentifier, [...byType.get(typeIdentifier) ?? [], ...lists]);
        }
    }
    types = { byType, until: now.getTime() + LIST_MAX_AGE_MS };
    return byType;
}

// =========================================================================
// The trusted lists
// =========================================================================

interface LoteDocument {
    LoTE: {
        ListAndSchemeInformation: { NextUpdate: string; LoTESequenceNumber?: number };
        TrustedEntitiesList?: {
            TrustedEntityInformation?: { TEName?: { value: string }[] };
            TrustedEntityServices: {
                ServiceInformation: {
                    ServiceTypeIdentifier: string;
                    ServiceStatus?: string;
                    ServiceDigitalIdentity?: { X509Certificates?: { val: string }[] };
                };
            }[];
        }[];
    };
}

interface Provider { name: string; issuance: X509Certificate[] }
interface List { providers: Provider[]; sequence: number; until: number }

const lists = new Map<string, List>();

/** Forgets what was downloaded. For the tests. */
export function forgetTrustedList(): void { lists.clear(); crls.clear(); types = null; }

async function listAt(url: string, now: Date, signerPem: string): Promise<Provider[]> {
    const cached = lists.get(url);
    if (cached && now.getTime() < cached.until) return cached.providers;
    const res = await fetch(url, { headers: { Accept: 'application/jose' } });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const list = await parseList((await res.text()).trim(), signerPem, now);
    if (cached && list.sequence < cached.sequence) throw new Error('it is older than the last one');
    lists.set(url, { ...list, until: Math.min(now.getTime() + LIST_MAX_AGE_MS, list.until) });
    return list.providers;
}

/** Verifies the list with the built-in certificate, never with the one it brings. */
async function parseList(jws: string, signerPem: string, now: Date): Promise<List> {
    const signer = new X509Certificate(signerPem);
    if (now < signer.notBefore || now > signer.notAfter) throw new Error('its signer certificate is not valid now');
    const { payload } = await compactVerify(jws, await importX509(signerPem, 'ES256'), { algorithms: ['ES256'] });
    const { LoTE } = JSON.parse(new TextDecoder().decode(payload)) as LoteDocument;

    const until = Date.parse(LoTE.ListAndSchemeInformation.NextUpdate);
    if (Number.isNaN(until) || now.getTime() >= until) throw new Error('it has expired');
    const providers = (LoTE.TrustedEntitiesList ?? []).map(entity => ({
        name: entity.TrustedEntityInformation?.TEName?.[0]?.value ?? '',
        issuance: entity.TrustedEntityServices.map(s => s.ServiceInformation)
            .filter(s => s.ServiceTypeIdentifier.endsWith('/Issuance') && (!s.ServiceStatus || s.ServiceStatus.endsWith('/SvcStatus/notified')))
            .flatMap(s => s.ServiceDigitalIdentity?.X509Certificates ?? [])
            .map(c => new X509Certificate(c.val)),
    }));
    return { providers, sequence: LoTE.ListAndSchemeInformation.LoTESequenceNumber ?? 0, until };
}
