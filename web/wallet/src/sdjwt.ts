import { sha256 } from './crypto';
import { base64urlDecodeJson, base64urlEncode } from './utils';
import type { ParsedSdJwt, Disclosure } from './types';

/** A claims path pointer (OpenID4VP 1.0 §7): null is every element of a list. */
export type Path = (string | number | null)[];

/** One claim of the credential, with the disclosures that it needs to be seen. */
export interface Node {
    path: Path;
    /** The value of a claim that has nothing inside; undefined for an object or a list. */
    value?: unknown;
    /** Members of an object or elements of a list. */
    children?: Map<string | number, Node>;
    list: boolean;
    /** Disclosures to show it whole: its own, the ones around it and the ones inside. */
    needs: string[];
    /** Disclosures to know that it exists: its own and the ones around it. */
    around: string[];
}

/**
 * The claims of an SD-JWT, with every disclosure in its place: a disclosure
 * counts where the credential has its digest (RFC 9901 §7.1), never by name.
 */
export async function parseSdJwtTree(sdJwt: string): Promise<Node> {
    const [jwt, ...rest] = sdJwt.split('~').filter(p => p.length > 0);
    const byDigest = new Map<string, { raw: string; content: unknown[] }>();
    for (const raw of rest) {
        try {
            const content = base64urlDecodeJson(raw) as unknown;
            if (Array.isArray(content)) byDigest.set(base64urlEncode(await sha256(raw)), { raw, content });
        } catch {
            // Not a disclosure: nothing points to it, so it is never sent.
        }
    }
    // Each digest counts once: a second one is an error of the issuer (§7.1).
    const take = (digest: unknown, length: number) => {
        const found = typeof digest === 'string' ? byDigest.get(digest) : undefined;
        if (!found || found.content.length !== length) return null;
        byDigest.delete(digest as string);
        return found;
    };
    const build = (value: unknown, path: Path, around: string[]): Node => {
        const node: Node = { path, list: Array.isArray(value), needs: around, around };
        if (typeof value !== 'object' || value === null) return { ...node, value };
        const children = new Map<string | number, Node>();
        if (Array.isArray(value)) {
            for (const element of value) {
                const digest = isObject(element) && Object.keys(element).length === 1 ? element['...'] : undefined;
                const hidden = digest === undefined ? null : take(digest, 2);
                if (digest !== undefined && !hidden) continue;
                const index = children.size;
                children.set(index, hidden
                    ? build(hidden.content[1], [...path, index], [...around, hidden.raw])
                    : build(element, [...path, index], around));
            }
        } else {
            const members = value as Record<string, unknown>;
            for (const [name, member] of Object.entries(members)) {
                if (name !== '_sd') children.set(name, build(member, [...path, name], around));
            }
            for (const digest of Array.isArray(members._sd) ? members._sd : []) {
                const hidden = take(digest, 3);
                if (!hidden) continue;
                const name = String(hidden.content[1]);
                if (!children.has(name)) children.set(name, build(hidden.content[2], [...path, name], [...around, hidden.raw]));
            }
        }
        const needs = new Set([...around, ...[...children.values()].flatMap(c => c.needs)]);
        return { ...node, children, needs: [...needs] };
    };
    return build(base64urlDecodeJson(jwt.split('.')[1]), [], []);
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** The claims that a path points to (OpenID4VP 1.0 §7.1.1); empty when it points to nothing. */
export function select(root: Node, path: Path): Node[] {
    let selected = [root];
    for (const part of path) {
        const wantsList = typeof part !== 'string';
        if (selected.some(n => !n.children || n.list !== wantsList)) return [];
        selected = selected.flatMap(n => part === null
            ? [...n.children!.values()]
            : n.children!.get(part) ?? []);
    }
    return selected;
}

/** Every value that a verifier sees with these disclosures, whether it asked for it or not. */
export function visibleLeaves(node: Node, disclosures: Set<string>): { path: Path; value: unknown; always: boolean }[] {
    if (!node.around.every(d => disclosures.has(d))) return [];
    // An empty object or list is also something that the verifier learns.
    if (!node.children?.size) {
        const value = node.children ? (node.list ? [] : {}) : node.value;
        return [{ path: node.path, value, always: node.around.length === 0 }];
    }
    return [...node.children.values()].flatMap(child => visibleLeaves(child, disclosures));
}

/** What the credential says, each claim in its place, without the parts of SD-JWT itself. */
export async function sdJwtClaims(sdJwt: string): Promise<Record<string, unknown>> {
    const valueOf = (node: Node): unknown => {
        if (!node.children) return node.value;
        const inside = [...node.children].map(([name, child]) => [name, valueOf(child)] as const);
        return node.list ? inside.map(([, value]) => value) : Object.fromEntries(inside);
    };
    const { _sd_alg, cnf, status, ...claims } = valueOf(await parseSdJwtTree(sdJwt)) as Record<string, unknown>;
    return claims;
}

/** Parse an SD-JWT VC string into structured data. */
export function parseSdJwt(sdJwtString: string): ParsedSdJwt {
    const parts = sdJwtString.split('~').filter(p => p.length > 0);
    const jwt = parts[0];
    const disclosureParts = parts.slice(1);

    const jwtParts = jwt.split('.');
    const header = base64urlDecodeJson(jwtParts[0]);
    const payload = base64urlDecodeJson(jwtParts[1]);

    const disclosedClaims: Record<string, unknown> = {};
    const disclosures: Disclosure[] = [];

    for (const d of disclosureParts) {
        try {
            const decoded = base64urlDecodeJson(d) as unknown;
            if (Array.isArray(decoded) && decoded.length >= 3) {
                const [salt, name, value] = decoded as [string, string, unknown];
                disclosedClaims[name] = value;
                disclosures.push({ salt, name, value, raw: d });
            }
        } catch {
            // skip unparseable disclosures
        }
    }

    // Merge plain claims from payload (skip internal SD-JWT fields)
    const allClaims: Record<string, unknown> = {};
    const skipKeys = new Set(['_sd', '_sd_alg', 'cnf', 'status']);
    for (const [k, v] of Object.entries(payload)) {
        if (!skipKeys.has(k)) allClaims[k] = v;
    }
    Object.assign(allClaims, disclosedClaims);

    return {
        raw: sdJwtString,
        header,
        payload,
        disclosedClaims,
        allClaims,
        disclosures,
        issuer: payload.iss as string,
        subject: payload.sub as string | undefined,
        vct: payload.vct as string | undefined,
        issuedAt: payload.iat as number | undefined,
        expiresAt: payload.exp as number | undefined,
        cnf: payload.cnf as { jwk?: JsonWebKey } | undefined,
        status: payload.status,
        sdAlg: payload._sd_alg as string | undefined,
    };
}
