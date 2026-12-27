// What the register says of a service: its registration certificate (WRPRC,
// ETSI TS 119 475), inside each request (verifier_info) and inside the metadata
// of an issuer (issuer_info).
import 'reflect-metadata'; // @peculiar/x509 needs it before its own import
import { X509Certificate } from '@peculiar/x509';
import { compactVerify } from 'jose';
import { REGISTRATION_CA_LIST_URL } from './constants';
import type { Msg } from './i18n';
import { statusInList } from './status';
import { findProvider, type Party } from './trust';
import type { DcqlQuery, InfoElement } from './types';
import { base64urlDecode } from './utils';

export interface Text { lang: string; value: string }

export interface RegisteredCredential {
    format: string;
    meta?: { vct_values?: string[]; doctype_value?: string };
    claim?: { path: (string | number | null)[] }[];
}

export interface Contact { name?: string; country?: string; email?: string; phone?: string; uri?: string }

/** The payload of a registration certificate. */
export interface Registration {
    name: string;
    sub_ln?: string;
    sub: string;
    country?: string;
    registry_uri?: string;
    service_id?: string;
    service_name?: string;
    srv_description?: Text[][];
    entitlements?: string[];
    privacy_policy?: string;
    info_uri?: string;
    support_uri?: string;
    supervisory_authority?: Contact;
    provides_attestations?: RegisteredCredential[];
    purpose?: Text[];
    credentials?: RegisteredCredential[];
    intended_use_id?: string;
    intermediary?: { sub: string; name?: string };
    act?: { sub: string; name?: string };
    exp?: number;
    status?: { status_list?: { uri: string; idx: number } };
}

export interface CheckedRegistration {
    registration: Registration;
    /** The certificates that signed it, leaf first (base64 DER). An embedded policy can name one. */
    x5c: string[];
}

const NO_REGISTRATION: Msg = 'The wallet could not check what this service registered.';

/** The registration certificate of elements, checked. A text for the person when there is none that is correct. */
export async function checkRegistration(
    elements: InfoElement[] | undefined, party: Party, now = new Date(),
): Promise<CheckedRegistration | Msg> {
    const element = (Array.isArray(elements) ? elements : []).find(e => e?.format === 'registration_cert' && typeof e.data === 'string');
    if (!element) return NO_REGISTRATION;
    try {
        const jws = new TextDecoder().decode(base64urlDecode(element.data as string));
        const { x5c = [] } = JSON.parse(new TextDecoder().decode(base64urlDecode(jws.split('.')[0]))) as { x5c?: string[] };
        const chain = x5c.map(der => new X509Certificate(der));
        const key = await chain[0].publicKey.export({ name: 'ECDSA', namedCurve: 'P-256' }, ['verify']);
        const { payload, protectedHeader } = await compactVerify(jws, key, { algorithms: ['ES256'] });
        if (protectedHeader.typ !== 'rc-wrp+jwt') throw new Error('wrong typ');
        await findProvider(REGISTRATION_CA_LIST_URL, chain, now);
        const registration = JSON.parse(new TextDecoder().decode(payload)) as Registration;
        if (!registration.exp || registration.exp * 1000 <= now.getTime()) throw new Error('expired');
        const list = registration.status?.status_list;
        if (list && await statusInList(list.uri, list.idx, now) !== 'valid') throw new Error('not in force');
        if (!isOf(registration, party)) return 'The register entry is of another service.';
        return { registration, x5c };
    } catch (e) {
        console.warn('Registration certificate refused:', e);
        return NO_REGISTRATION;
    }
}

/** The access certificate is of the same service, or of its intermediary (RPRC_17a). */
function isOf(registration: Registration, party: Party): boolean {
    const intermediary = registration.intermediary ?? registration.act;
    if (intermediary) return intermediary.sub === party.identifier;
    return registration.sub === party.identifier && (!party.service || party.service === registration.service_id);
}

const typesOf = (c: RegisteredCredential): string[] => c.meta?.doctype_value ? [c.meta.doctype_value] : c.meta?.vct_values ?? [];

const samePath = (registered: (string | number | null)[], asked: (string | number | null)[]): boolean =>
    registered.length <= asked.length && registered.every((part, i) => part === asked[i] || (part === null && typeof asked[i] === 'number'));

/** A claim of a type of credential, or the whole type when there is no name. */
export interface Asked { type: string; name?: string }

/** What the request asks for and the register does not have (RPRC_21). */
export function notRegistered(registration: Registration, query: DcqlQuery): Asked[] {
    const out = new Map<string, Asked>();
    for (const q of query.credentials) {
        const types = q.format === 'mso_mdoc' ? [q.meta?.doctype_value ?? ''] : q.meta?.vct_values ?? [];
        for (const type of types) {
            const entries = (registration.credentials ?? []).filter(c => c.format === q.format && typesOf(c).includes(type));
            if (entries.length === 0) {
                out.set(type, { type });
                continue;
            }
            for (const { path } of q.claims ?? []) {
                // An entry without claims registers the credential, not its data.
                if (!entries.some(e => (e.claim ?? []).some(c => samePath(c.path, path)))) {
                    out.set(type + ' ' + path.join('.'), { type, name: String(path.filter(part => typeof part === 'string').at(-1) ?? '') });
                }
            }
        }
    }
    return [...out.values()];
}

const ISSUER_ENTITLEMENTS = /\/(PID_Provider|QEAA_Provider|PUB_EAA_Provider|Non_Q_EAA_Provider)$/;

/** Why this issuer cannot issue these types, or null (ISSU_24a, 24b, 34a and 34b; RPRC_23). */
export function cannotIssue(registration: Registration, types: string[]): Msg | null {
    if (!registration.entitlements?.some(e => ISSUER_ENTITLEMENTS.test(e))) return 'This service is not registered as an issuer.';
    const provided = (registration.provides_attestations ?? []).flatMap(typesOf);
    return types.every(t => provided.includes(t)) ? null : 'This issuer is not registered to issue this credential.';
}

/** The text in the language of the person, or in English, or the first one. */
export function textIn(lang: string, texts: Text[] | undefined): string {
    const list = texts ?? [];
    const by = (l: string) => list.find(t => t.lang.toLowerCase().split('-')[0] === l)?.value;
    return by(lang) ?? by('en') ?? list[0]?.value ?? '';
}
