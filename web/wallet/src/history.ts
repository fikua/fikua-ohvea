// What the wallet writes down of each operation, with the data model of EC TS10
// v1.1: never a value of the person, only the names of the data (DASH_03a).
// Members that TS10 asks for and the wallet does not know stay out.
import type { Candidate, SharedClaim } from './dcql';
import type { Contact, Registration, Text } from './registration';
import type { ActivityEntry, DcqlQuery, Provider, StoredCredential } from './types';

export interface Identifier { type: string; identifier: string }
export interface ClaimInfo { credentialIdentifier: string; claims: string[] }

export interface Transaction {
    transactionIdentifier: string;
    time: string;
    transactionType: 'Presentation' | 'CredentialIssuance' | 'CredentialReissuance' | 'CredentialDeletion'
        | 'DataDeletionRequest' | 'DPAReport' | 'OtherTransaction';
    transactionResult: 'Completed' | 'NotCompleted';
    reasonOfNoncompletion?: string;
    interactingPartyIdentifier?: Identifier;
    interactingPartyType?: string;
    interactingPartyName?: string;
    interactingPartyContact?: string[];
    /** Of Ohvea: the service of the register (DASH_03 b). */
    interactingPartyService?: string;
    isIntermediary?: boolean;
    intermediaryIdentifier?: Identifier;
    intermediaryName?: string;
    registrarURL?: string;
    purpose?: { lang: string; content: string }[];
    privacyPolicy?: { type: string; policyURI: string };
    dpaName?: string;
    dpaCountry?: string;
    dpaContact?: string[];
    listOfClaimsRequested?: ClaimInfo[];
    listOfClaimsPresented?: ClaimInfo[];
    listOfClaims?: ClaimInfo[];
    credentialNumberRequested?: number;
    credentialNumberIssued?: number;
    credentialIdentifier?: string | string[];
    isUserTriggered?: boolean;
    credentialIssuerIdentifier?: Identifier;
    credentialIssuerName?: string;
    description?: string;
}

const ID_TYPE = 'http://data.europa.eu/eudi/id/EUID';
const identifier = (value: string | undefined): Identifier | undefined => value ? { type: ID_TYPE, identifier: value } : undefined;

const header = (type: Transaction['transactionType'], reason?: string): Transaction => ({
    transactionIdentifier: crypto.randomUUID(), time: new Date().toISOString().slice(0, 19), transactionType: type,
    transactionResult: reason === undefined ? 'Completed' : 'NotCompleted',
    ...(reason === undefined ? {} : { reasonOfNoncompletion: reason }),
});

const contents = (texts: Text[] | undefined) => texts?.map(({ lang, value }) => ({ lang, content: value }));
const contacts = (...all: (string | undefined)[]) => all.filter((c): c is string => Boolean(c));

/** Which data of which type a query asks for. */
export function requested(query: DcqlQuery | undefined): ClaimInfo[] {
    return (query?.credentials ?? []).flatMap(q => (q.meta?.doctype_value ? [q.meta.doctype_value] : q.meta?.vct_values ?? [])
        .map(type => ({ credentialIdentifier: type, claims: (q.claims ?? []).map(c => c.path.filter(p => p !== null).join('.')) })));
}

export function presented(chosen: Iterable<Candidate>): ClaimInfo[] {
    const names = (shares: SharedClaim[]) => shares.map(s => s.path.join('.'));
    return [...chosen].map(c => ({ credentialIdentifier: c.credential.vct, claims: names(c.shares) }));
}

export interface Asker { name: string; identifier: string; country: string; service: string }

/** A presentation. Without a reason it was completed. */
export function presentation(
    asker: Asker | null, registration: Registration | null, asked: ClaimInfo[], given: ClaimInfo[], reason?: string,
): Transaction {
    const intermediary = registration?.intermediary ?? registration?.act;
    const authority: Contact = registration?.supervisory_authority ?? {};
    return {
        ...header('Presentation', reason),
        interactingPartyIdentifier: identifier(registration?.sub ?? asker?.identifier), interactingPartyType: 'ServiceProvider',
        interactingPartyName: registration?.name ?? asker?.name, interactingPartyService: registration?.service_id ?? asker?.service,
        interactingPartyContact: contacts(registration?.country ?? asker?.country, registration?.support_uri, registration?.info_uri),
        isIntermediary: Boolean(intermediary),
        ...(intermediary ? { intermediaryIdentifier: identifier(intermediary.sub), intermediaryName: intermediary.name } : {}),
        registrarURL: registration?.registry_uri, purpose: contents(registration?.purpose),
        ...(registration?.privacy_policy ? {
            privacyPolicy: { type: 'http://data.europa.eu/eudi/policy/privacy-statement', policyURI: registration.privacy_policy },
        } : {}),
        dpaName: authority.name, dpaCountry: authority.country, dpaContact: contacts(authority.email, authority.phone, authority.uri),
        listOfClaimsRequested: asked, listOfClaimsPresented: given,
    };
}

export function issuance(o: {
    issuer: string; provider?: Provider; types: string[]; asked: number; issued: number; byPerson: boolean; again?: boolean; reason?: string;
    registration?: Registration | null;
}): Transaction {
    return {
        ...header(o.again ? 'CredentialReissuance' : 'CredentialIssuance', o.reason),
        interactingPartyIdentifier: identifier(o.provider?.identifier), interactingPartyType: o.provider?.type,
        interactingPartyName: o.provider?.name ?? o.issuer,
        interactingPartyContact: contacts(o.registration?.country, o.registration?.support_uri, o.registration?.info_uri, o.issuer),
        interactingPartyService: o.registration?.service_id, registrarURL: o.registration?.registry_uri,
        credentialNumberRequested: o.asked, credentialNumberIssued: o.issued, credentialIdentifier: o.types, isUserTriggered: o.byPerson,
    };
}

export const deletion = (cred: StoredCredential): Transaction => ({
    ...header('CredentialDeletion'), credentialIdentifier: cred.vct,
    credentialIssuerIdentifier: identifier(cred.provider?.identifier), credentialIssuerName: cred.provider?.name ?? cred.issuerName,
});

export const deletionRequest = (of: Transaction): Transaction => ({
    ...header('DataDeletionRequest'), interactingPartyIdentifier: of.interactingPartyIdentifier,
    interactingPartyName: of.interactingPartyName, listOfClaims: of.listOfClaimsPresented,
});

export const report = (of: Transaction, channel: string): Transaction => ({
    ...header('DPAReport'), dpaName: of.dpaName, dpaCountry: of.dpaCountry, dpaContact: [channel],
});

export const other = (description: string): Transaction => ({ ...header('OtherTransaction'), description });

/** An operation of an earlier version of the wallet, with the little that it wrote. */
export function transactionOf(entry: ActivityEntry): Transaction {
    if (entry.transaction) return entry.transaction;
    const { transactionIdentifier: _, ...rest } = header('OtherTransaction', entry.type === 'failed' ? entry.details ?? '' : undefined);
    return {
        ...rest, transactionIdentifier: 'activity-' + entry.timestamp + '-' + entry.id, time: new Date(entry.timestamp).toISOString().slice(0, 19),
        description: [entry.action, entry.credentialName, entry.issuerOrVerifier].filter(Boolean).join(' · '),
    };
}

// --- Asking to delete the data, and reporting a request (EC TS7 and TS8) ---

/** A way to reach somebody: a web page, a mail or a phone call. */
export interface Channel { kind: 'web' | 'mail' | 'phone'; target: string }

export function channelsOf(all: string[] | undefined): Channel[] {
    return (all ?? []).flatMap((c): Channel[] => {
        const target = c.replace(/^(mailto|tel):/i, '');
        if (/^https:\/\//i.test(c)) return [{ kind: 'web', target: c }];
        if (/^[^\s@?&]+@[^\s@?&]+$/.test(target)) return [{ kind: 'mail', target }];
        return /^\+?[\d\s()-]{6,}$/.test(target) ? [{ kind: 'phone', target: target.replace(/[^\d+]/g, '') }] : [];
    });
}

/** The address that opens the channel. The mail goes with its subject and its text. */
export function channelUrl({ kind, target }: Channel, subject: string, body: string): string {
    if (kind === 'web') return target;
    if (kind === 'phone') return 'tel:' + target;
    return `mailto:${target}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;
}

/** The operation as lines of text, for a mail. */
export function describe(of: Transaction): string {
    const list = (claims?: ClaimInfo[]) => (claims ?? []).map(c => `${c.credentialIdentifier}: ${c.claims.join(', ')}`).join('; ');
    return [
        `Service: ${of.interactingPartyName ?? '-'} (${of.interactingPartyIdentifier?.identifier ?? '-'}, ${of.interactingPartyService ?? '-'})`,
        ...(of.isIntermediary ? [`Intermediary: ${of.intermediaryName ?? '-'} (${of.intermediaryIdentifier?.identifier ?? '-'})`] : []),
        `Date (UTC): ${of.time}`,
        `Operation: ${of.transactionIdentifier}`,
        `Data asked for: ${list(of.listOfClaimsRequested) || '-'}`,
        `Data given: ${list(of.listOfClaimsPresented) || '-'}`,
    ].join('\n');
}
