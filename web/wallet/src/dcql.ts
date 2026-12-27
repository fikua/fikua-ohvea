// What a request asks for and what the wallet can answer (DCQL, OpenID4VP 1.0
// §6 and §7). The plan has only what the wallet can give in full: when a
// credential does not have everything asked for, it does not count (§6.4.1).
import 'reflect-metadata'; // @peculiar/x509 needs it before its own import
import { AuthorityKeyIdentifierExtension, X509Certificate } from '@peculiar/x509';
import { parseMdoc } from './mdoc';
import { parseSdJwtTree, select, visibleLeaves, type Node, type Path } from './sdjwt';
import { base64urlDecode, base64urlEncode } from './utils';
import type { DcqlClaimQuery, DcqlCredentialQuery, DcqlQuery, StoredCredential } from './types';

/** One piece of data that the verifier will see. */
export interface SharedClaim {
    path: Path;
    value: unknown;
    /** The credential shows it to every verifier: the person cannot hide it. */
    always: boolean;
}

/** A credential that answers a query, and what it would send. */
export interface Candidate {
    credential: StoredCredential;
    shares: SharedClaim[];
    /** SD-JWT VC: the disclosures to send. */
    disclosures: string[];
    /** mdoc: the elements to send, as [namespace, element]. */
    elements: [string, string][];
}

/** One decision of the person: which of the options to answer, if any. */
export interface Choice {
    required: boolean;
    /** Each option is a list of query ids. Only the ones the wallet can answer. */
    options: string[][];
}

export interface Plan {
    choices: Choice[];
    candidates: Map<string, Candidate[]>;
}

/** The request is not a DCQL query that can be evaluated. */
export class InvalidQueryError extends Error {}

/** The wallet does not have what the request asks for. */
export class NoMatchError extends Error {
    /** types: the credential types without an answer. held: the wallet has one, but not all the data asked for. */
    constructor(readonly types: string[], readonly held: boolean) {
        super('No credential answers the request');
    }
}

// Data that describes the credential and not the person. It always goes, and it
// is not in the list the person reads.
const TECHNICAL = new Set(['iss', 'iat', 'nbf', 'exp', 'vct', 'vct#integrity', 'cnf', 'status', '_sd_alg']);

const ID = /^[A-Za-z0-9_-]+$/;

export async function planPresentation(query: DcqlQuery | undefined, held: StoredCredential[]): Promise<Plan> {
    checkQuery(query);
    const candidates = new Map<string, Candidate[]>();
    const typeHeld = new Set<string>();
    for (const q of query.credentials) {
        const ofType = held.filter(c => isOfType(c, q) && isFromAuthority(c, q));
        if (ofType.length > 0) typeHeld.add(q.id);
        const found = (await Promise.all(ofType.map(c => answer(c, q)))).filter(c => c !== null);
        if (found.length > 0) candidates.set(q.id, found);
    }

    // Without credential_sets every credential is asked for (§6.4.2).
    const sets = query.credential_sets ?? [{ options: [query.credentials.map(q => q.id)] }];
    const choices: Choice[] = [];
    for (const set of sets) {
        const options = set.options.filter(ids => ids.every(id => candidates.has(id)));
        const required = set.required ?? true;
        if (options.length > 0) {
            choices.push({ required, options });
        } else if (required) {
            const missing = query.credentials.filter(q => set.options.flat().includes(q.id) && !candidates.has(q.id));
            throw new NoMatchError(missing.map(typeName), missing.every(q => typeHeld.has(q.id)));
        }
    }
    if (choices.length === 0) throw new NoMatchError(query.credentials.map(typeName), false);
    return { choices, candidates };
}

/** The query ids to answer. picked has the option of each choice, or -1 for none. */
export function queriesToAnswer(plan: Plan, picked: number[]): string[] {
    return [...new Set(plan.choices.flatMap((choice, i) => choice.options[picked[i]] ?? []))];
}

const typeName = (q: DcqlCredentialQuery): string => q.meta?.doctype_value ?? q.meta?.vct_values?.join(', ') ?? q.id;

function checkQuery(query: DcqlQuery | undefined): asserts query is DcqlQuery {
    const invalid = () => new InvalidQueryError('Rejected: the request is not well formed');
    const unique = (ids: unknown[]) => new Set(ids).size === ids.length
        && ids.every(id => typeof id === 'string' && ID.test(id));
    const list = (v: unknown): v is unknown[] => Array.isArray(v) && v.length > 0;

    if (!query || !list(query.credentials) || !unique(query.credentials.map(q => q?.id))) throw invalid();
    for (const q of query.credentials) {
        // Without its type, any credential would be an answer (§6.1, B.2.3, B.3.5).
        const { meta } = q;
        if (typeof meta !== 'object' || meta === null) throw invalid();
        if (q.format === 'mso_mdoc' ? typeof meta.doctype_value !== 'string'
            : !(list(meta.vct_values) && meta.vct_values.every(v => typeof v === 'string'))) throw invalid();
        if (q.claims !== undefined && !(list(q.claims) && q.claims.every(c => list(c?.path)
            && (c.values === undefined || list(c.values))))) throw invalid();
        if (q.claim_sets === undefined) continue;
        const ids = (q.claims ?? []).map(c => c.id);
        if (!q.claims || !unique(ids) || !list(q.claim_sets)
            || !q.claim_sets.every(set => list(set) && set.every(id => ids.includes(id)))) throw invalid();
    }
    if (query.credential_sets === undefined) return;
    const ids = query.credentials.map(q => q.id);
    if (!list(query.credential_sets) || !query.credential_sets.every(set => list(set?.options)
        && set.options.every(option => list(option) && option.every(id => ids.includes(id))))) throw invalid();
}

function isOfType(c: StoredCredential, q: DcqlCredentialQuery): boolean {
    if (c.format !== q.format) return false;
    if (q.format === 'mso_mdoc') return q.meta?.doctype_value === c.vct;
    return q.meta?.vct_values?.includes(c.vct) ?? false;
}

/**
 * trusted_authorities (§6.1.1): one entry is enough. The wallet only knows aki.
 * An entry of another type cannot be ruled out here, and the verifier checks
 * the issuer in any case.
 */
function isFromAuthority(c: StoredCredential, q: DcqlCredentialQuery): boolean {
    if (!q.trusted_authorities?.length) return true;
    if (q.trusted_authorities.some(a => a.type !== 'aki')) return true;
    const asked = new Set(q.trusted_authorities.flatMap(a => a.values));
    return issuerChain(c).some(der => {
        try {
            const keyId = new X509Certificate(der).getExtension(AuthorityKeyIdentifierExtension)?.keyId;
            return keyId !== undefined && asked.has(base64urlEncode(Uint8Array.from(keyId.match(/../g)!, h => parseInt(h, 16))));
        } catch {
            return false;
        }
    });
}

function issuerChain(c: StoredCredential): Uint8Array<ArrayBuffer>[] {
    if (c.format === 'mso_mdoc') return parseMdoc(c.rawSdJwt).x5chain as Uint8Array<ArrayBuffer>[];
    const header = JSON.parse(new TextDecoder().decode(base64urlDecode(c.rawSdJwt.split('.')[0]))) as { x5c?: string[] };
    return (header.x5c ?? []).map(b64 => Uint8Array.from(atob(b64), ch => ch.charCodeAt(0)));
}

async function answer(credential: StoredCredential, q: DcqlCredentialQuery): Promise<Candidate | null> {
    const find = credential.format === 'mso_mdoc' ? mdocClaims(credential) : await sdJwtClaims(credential);
    // Without claim_sets every claim is asked for; with them, the first set that
    // the credential has (§6.4.1).
    const claims = q.claims ?? [];
    const sets = q.claim_sets?.map(ids => ids.map(id => claims.find(c => c.id === id)!)) ?? [claims];
    for (const set of sets) {
        const found = find(set);
        if (found) return { credential, ...found };
    }
    return null;
}

type Found = Omit<Candidate, 'credential'>;

const isAsked = (value: unknown, query: DcqlClaimQuery): boolean =>
    !query.values || query.values.some(v => v === value);

async function sdJwtClaims(credential: StoredCredential): Promise<(claims: DcqlClaimQuery[]) => Found | null> {
    const tree = await parseSdJwtTree(credential.rawSdJwt);
    return claims => {
        const chosen = new Set<string>();
        for (const claim of claims) {
            const nodes = select(tree, claim.path).filter((n: Node) => isAsked(n.value, claim));
            if (nodes.length === 0) return null;
            nodes.forEach(n => n.needs.forEach(d => chosen.add(d)));
        }
        const shares = visibleLeaves(tree, chosen)
            .filter(leaf => !(leaf.path.length === 1 && TECHNICAL.has(String(leaf.path[0])))
                && !TECHNICAL_ROOTS.has(String(leaf.path[0])));
        return { shares, disclosures: [...chosen], elements: [] };
    };
}

// Objects of the credential itself: nothing inside is about the person.
const TECHNICAL_ROOTS = new Set(['cnf', 'status']);

function mdocClaims(credential: StoredCredential): (claims: DcqlClaimQuery[]) => Found | null {
    const { nameSpaces } = parseMdoc(credential.rawSdJwt);
    return claims => {
        const shares: SharedClaim[] = [];
        for (const claim of claims) {
            const [namespace, element, ...rest] = claim.path;
            if (typeof namespace !== 'string' || typeof element !== 'string' || rest.length > 0) return null;
            const items = nameSpaces.get(namespace);
            if (!items?.has(element) || !isAsked(items.get(element), claim)) return null;
            if (shares.some(s => s.path[0] === namespace && s.path[1] === element)) continue;
            shares.push({ path: [namespace, element], value: items.get(element), always: false });
        }
        return { shares, disclosures: [], elements: shares.map(s => s.path as [string, string]) };
    };
}

// The photo of the PID and of the driving licence, and the other biometric data
// that ISO/IEC 18013-5 and the PID Rulebook name (ARF 3.0, RPA_07c).
const BIOMETRIC = /^(portrait|picture|signature_usual_mark|biometric_template_.+)$/;

export const isBiometric = (claim: SharedClaim): boolean =>
    claim.path.some(part => typeof part === 'string' && BIOMETRIC.test(part));
