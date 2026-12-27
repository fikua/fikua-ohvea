// The activity: every operation of the wallet, what the person can do about
// each one, and how to take the list out or delete it (ARF 3.0, topics 19, 48
// and 50; EC TS7, TS8 and TS10).
import { exportActivity } from './backup';
import { $, askPassword, button, download, element } from './dom';
import {
    channelsOf, channelUrl, deletionRequest, describe, report, transactionOf, type Channel, type ClaimInfo, type Transaction,
} from './history';
import { currentLang, t, tr, type Msg } from './i18n';
import { textIn } from './registration';
import { deleteActivity, getAllActivity, logActivity } from './storage';
import type { ActivityEntry } from './types';
import { formatTime, isHttpUrl } from './utils';

/** How the wallet writes the name of a claim. */
type Label = (name: string) => string;
let label: Label = name => name;

export function initActivity(claimLabel: Label): void {
    label = claimLabel;
    $('btn-activity-export').addEventListener('click', () => { void takeOut(); });
    $('btn-activity-delete').addEventListener('click', () => { void deleteAll(); });
    $('btn-close-activity').addEventListener('click', () => dialog().close());
}

const dialog = () => $('activity-modal') as HTMLDialogElement;

export async function renderActivity(): Promise<void> {
    const activities = (await getAllActivity()).sort((a, b) => b.timestamp - a.timestamp);
    $('activity-actions').classList.toggle('hidden', activities.length === 0);
    if (activities.length === 0) {
        $('activity-list').replaceChildren(element('div', 'empty-state', '',
            element('p', '', t('No activity yet')), element('span', '', t('Your credential activity will appear here'))));
        return;
    }
    $('activity-list').replaceChildren(...activities.map(entry => {
        const item = element('button', 'activity-item', '',
            element('span', 'activity-dot activity-dot--' + entry.type),
            element('div', 'activity-info', '', element('strong', '', tr(entry.action)),
                element('span', '', [entry.credentialName, entry.issuerOrVerifier].filter(Boolean).join(' — '))),
            element('span', 'activity-time', formatTime(entry.timestamp)));
        item.type = 'button';
        item.addEventListener('click', () => show(entry));
        return item;
    }));
}

async function takeOut(): Promise<void> {
    const answer = await askPassword('Export the activity', 'The file is encrypted with this password. Without it nobody can open the file.');
    if (answer) download('ohvea-activity.jwe', await exportActivity(await getAllActivity(), answer.password), 'application/jose');
}

async function deleteAll(): Promise<void> {
    if (!confirm(t('Delete all the activity? You will no longer be able to see who got your data, nor ask them to delete it.'))) return;
    for (const { id } of await getAllActivity()) await deleteActivity(id!);
    await renderActivity();
}

// --- One operation ---

function show(entry: ActivityEntry): void {
    const of = transactionOf(entry);
    const rows: [Msg, string | undefined][] = [
        ['Date', formatTime(entry.timestamp)],
        ['Result', t(of.transactionResult === 'Completed' ? 'Completed' : 'Not completed')],
        ['Reason', of.reasonOfNoncompletion && tr(of.reasonOfNoncompletion)],
        ['Service', of.interactingPartyName ?? of.credentialIssuerName],
        ['Identifier', (of.interactingPartyIdentifier ?? of.credentialIssuerIdentifier)?.identifier],
        ['Through', of.intermediaryName ?? of.intermediaryIdentifier?.identifier],
        ['Purpose', textIn(currentLang(), of.purpose?.map(p => ({ lang: p.lang, value: p.content })))],
        ['Data asked for', names(of.listOfClaimsRequested)],
        ['Data given', of.transactionType === 'Presentation' ? names(of.listOfClaimsPresented) || t('None') : undefined],
        ['Data to delete', names(of.listOfClaims)],
        ['Credential Type', [of.credentialIdentifier ?? []].flat().join(', ')],
        ['Authority', of.dpaName],
    ];
    const list: HTMLElement[] = rows.filter(([, value]) => value).map(([name, value]) => element('div', 'claim-row', '',
        element('span', 'claim-label', t(name)), element('span', 'claim-value', value)));
    const policy = of.privacyPolicy?.policyURI;
    if (policy && isHttpUrl(policy)) list.push(link(policy, 'Privacy policy of the service'));

    $('activity-title').textContent = tr(entry.action);
    $('activity-detail').replaceChildren(element('div', 'claims-list', '', ...list), ...actions(entry, of));
    dialog().showModal();
}

const names = (claims: ClaimInfo[] | undefined) => (claims ?? [])
    .map(c => c.credentialIdentifier + ': ' + (c.claims.map(path => label(path.split('.').at(-1)!)).join(', ') || t('All the data'))).join(' · ');

function link(url: string, text: Msg): HTMLElement {
    const a = element('a', 'btn-link', t(text));
    a.href = url;
    a.target = '_blank';
    a.rel = 'noopener noreferrer';
    return a;
}

function actions(entry: ActivityEntry, of: Transaction): HTMLElement[] {
    const out: HTMLElement[] = [];
    if (of.transactionType === 'Presentation') {
        if (of.listOfClaimsPresented?.length) {
            out.push(...section('Ask them to delete your data', 'You have the right to ask for it (GDPR, article 17). The service has to answer you.',
                channelsOf(of.interactingPartyContact), async channel => {
                    openChannel(channel, 'Request to delete personal data (GDPR, Article 17)',
                        'I ask you to delete the personal data that my wallet gave you in this operation.\n\n' + describe(of));
                    await logActivity('Asked to delete data', '', of.interactingPartyName ?? '', 'request', undefined, deletionRequest(of));
                }, 'The register does not say how to contact this service.'));
        }
        out.push(...section('Report this request', 'If you think that they should not ask for this data, tell the data protection authority.',
            channelsOf(of.dpaContact), async channel => {
                openChannel(channel, 'Report of a suspicious request for personal data',
                    'I report this request for personal data that my wallet received.\n\n' + describe(of));
                await logActivity('Request reported', '', of.interactingPartyName ?? '', 'request', undefined, report(of, channel.target));
            }, 'The register does not say which authority supervises this service.'));
        out.push(button('Download the details for the report', () =>
            download('ohvea-operation.json', JSON.stringify({ TransactionLog: [of] }, null, 2), 'application/json')));
    }
    out.push(button('Delete from the activity', async () => {
        if (!confirm(t('Delete this operation? You will no longer be able to see it, nor ask the service to delete your data.'))) return;
        await deleteActivity(entry.id!);
        dialog().close();
        await renderActivity();
    }, 'btn btn-danger'));
    return out;
}

const CHANNEL_TEXTS: Record<Channel['kind'], Msg> = { web: 'Open their website', mail: 'Write a mail', phone: 'Call' };

function section(title: Msg, help: Msg, channels: Channel[], start: (c: Channel) => Promise<void>, none: Msg): HTMLElement[] {
    const heading = element('h4', '', t(title));
    if (channels.length === 0) return [heading, element('p', 'flow-sub', t(none))];
    return [heading, element('p', 'flow-sub', t(help)),
        element('div', 'consent-actions', '', ...channels.map(channel => button(CHANNEL_TEXTS[channel.kind], async () => {
            await start(channel);
            await renderActivity();
        }))),
    ];
}

function openChannel(channel: Channel, subject: string, body: string): void {
    window.open(channelUrl(channel, subject, body), channel.kind === 'web' ? '_blank' : '_self', 'noopener,noreferrer');
}
