import './style.css';
import './brand/brand.css';

import { currentLang, initI18n, t, tr, type Msg } from './i18n';
import {
    ISSUER_BASE, WALLET_BASE, PASSKEY_KEY, REVOCATION_CODE_KEY, IDLE_MS, PRIVACY_KEY, AUTH_FLOW_KEY,
    PENDING_CALLBACK_KEY, PENDING_OFFER_KEY, PENDING_PRESENTATION_KEY, PRE_AUTH_GRANT,
} from './constants';
import { esc, formatDate, generateRandomString, isHttpUrl } from './utils';
import { generatePkce } from './crypto';
import {
    openDb, saveCredential, saveGrant, getGrant, cleanGrants, getCredential, getAllCredentials, removeCredential,
    forgetIssuanceTokens, markRevoked, logActivity,
} from './storage';
import { activate, deleteKeys, endSession, hasSession, login, ProviderError, revokeWithCode, touchSession } from './provider';
import {
    attestationFor, clientAuth, copyWasSeen, newGrant, providerOf, receiveCredential, renew, renewAll, revokeOwn, unusedCopies,
    type Issuance, type Received,
} from './issuing';
import { initActivity, renderActivity } from './activityView';
import { initWalletTab, renderToRestore, restored, wipe } from './walletTab';
import type { CredentialInfo } from './backup';
import { issuance, presentation, presented, requested, type ClaimInfo } from './history';
import { checkRegistration, notRegistered, textIn, type CheckedRegistration } from './registration';
import { allows } from './disclosure';
import { currentStatus, knownStatus, type Status } from './status';
import { InvalidQueryError, NoMatchError, planPresentation, type Candidate, type Plan } from './dcql';
import { drawPresentationConsent } from './presentationConsent';
import { startScanning } from './qr-scanner';
import {
    parseCredentialOfferFromUrl, presentationRequestFromUrl, isPresentationRequest, fetchCredentialOffer,
    fetchIssuer, fetchAuthServerMetadata, resolveAuthServerUrl, issuerWarnings, type CheckedIssuer,
    byScope, credentialConfig, authorizationCode, scopeOf, supportedConfigs,
    analyzeGrant, requestToken, notifyIssuer,
    pushAuthorizationRequest, getPreAuthCode, getPreAuthTxCode,
    fetchRequestObject, buildAnswer, submitPresentation,
} from './protocol';
import { UntrustedVerifierError, type Verifier } from './trust';
import type {
    CredentialOffer, CredentialIssuerMetadata, GrantInfo, OfferData, StoredCredential,
    AuthFlowState, AuthCodeGrant, DcqlQuery, Provider,
} from './types';

// =========================================================================
// DOM References
// =========================================================================

// Before anything else reads or writes the page.
initI18n();

const $ = (id: string) => document.getElementById(id)!;

const screenLogin = $('screen-login');
const screenWallet = $('screen-wallet');
const screenFlow = $('screen-flow');
const screenDetail = $('screen-detail');

// =========================================================================
// Screen Navigation
// =========================================================================

function showScreen(name: 'login' | 'wallet' | 'flow' | 'detail'): void {
    screenLogin.classList.toggle('hidden', name !== 'login');
    screenWallet.classList.toggle('hidden', name !== 'wallet');
    screenFlow.classList.toggle('hidden', name !== 'flow');
    screenDetail.classList.toggle('hidden', name !== 'detail');
}

function showLoginPhase(name: 'start' | 'create' | 'install' | 'loading'): void {
    $('login-phase-start').classList.toggle('hidden', name !== 'start');
    $('login-phase-create').classList.toggle('hidden', name !== 'create');
    $('login-phase-install').classList.toggle('hidden', name !== 'install');
    $('login-phase-loading').classList.toggle('hidden', name !== 'loading');
}

function showFlowPhase(phase: 'processing' | 'consent' | 'done' | 'error'): void {
    $('flow-processing').classList.toggle('hidden', phase !== 'processing');
    $('flow-consent').classList.toggle('hidden', phase !== 'consent');
    $('flow-done').classList.toggle('hidden', phase !== 'done');
    $('flow-error').classList.toggle('hidden', phase !== 'error');
}

function updateFlowStatus(msg: Msg): void {
    $('flow-status').textContent = t(msg);
    plog('step', msg);
}

// detail: the part that is not translated, such as a credential type.
function showFlowError(msg: string, detail = ''): void {
    showFlowPhase('error');
    $('flow-error-msg').textContent = (tr(msg) + ' ' + detail).trim();
    plog('error', (msg + ' ' + detail).trim());
}

// =========================================================================
// Protocol Log
// =========================================================================

interface LogEntry {
    time: string;
    level: 'info' | 'step' | 'error' | 'ok';
    message: string;
}

const protocolLogs: LogEntry[] = [];
const MAX_LOGS = 200;

function plog(level: LogEntry['level'], message: string): void {
    const now = new Date();
    const time = now.toLocaleTimeString('en-GB', { hour12: false }) + '.' + String(now.getMilliseconds()).padStart(3, '0');
    protocolLogs.push({ time, level, message });
    if (protocolLogs.length > MAX_LOGS) protocolLogs.shift();
    renderLogs();
}

function renderLogs(): void {
    const container = document.getElementById('logs-list');
    if (!container) return;
    const empty = container.querySelector('.empty-state');
    if (empty && protocolLogs.length > 0) empty.remove();

    // Only append the last entry for performance
    const entry = protocolLogs[protocolLogs.length - 1];
    const div = document.createElement('div');
    div.className = 'log-entry log-' + entry.level;
    div.innerHTML = '<span class="log-time">' + esc(entry.time) + '</span>'
        + '<span class="log-level">' + esc(entry.level.toUpperCase()) + '</span>'
        + '<span class="log-msg">' + esc(entry.message) + '</span>';
    container.appendChild(div);
    container.scrollTop = container.scrollHeight;
}

// =========================================================================
// Theme
// =========================================================================

const html = document.documentElement;
const savedTheme = localStorage.getItem('fikua-theme');
if (savedTheme) {
    html.setAttribute('data-theme', savedTheme);
} else if (window.matchMedia('(prefers-color-scheme: dark)').matches) {
    html.setAttribute('data-theme', 'dark');
}

document.querySelectorAll('.theme-toggle').forEach(btn => {
    btn.addEventListener('click', () => {
        const next = html.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        html.setAttribute('data-theme', next);
        localStorage.setItem('fikua-theme', next);
    });
});

// =========================================================================
// Privacy Mode
// =========================================================================

let privacyMode = localStorage.getItem(PRIVACY_KEY) === 'true';

function applyPrivacy(): void {
    document.body.classList.toggle('privacy-blur', privacyMode);
    document.querySelectorAll('.icon-eye').forEach(el => el.classList.toggle('hidden', privacyMode));
    document.querySelectorAll('.icon-eye-off').forEach(el => el.classList.toggle('hidden', !privacyMode));
}

function togglePrivacy(): void {
    privacyMode = !privacyMode;
    localStorage.setItem(PRIVACY_KEY, privacyMode.toString());
    applyPrivacy();
}

$('btn-privacy').addEventListener('click', togglePrivacy);
$('btn-privacy-detail').addEventListener('click', togglePrivacy);

// =========================================================================
// Passkey Auth
// =========================================================================

const hasPasskey = (): boolean => !!localStorage.getItem(PASSKEY_KEY);

// Runs a ceremony with the provider and opens the wallet.
async function enter(waiting: Msg, ceremony: () => Promise<{ revocationCode: string } | void>): Promise<void> {
    showLoginPhase('loading');
    document.querySelector('.login-status')!.textContent = t(waiting);
    $('login-message').textContent = '';
    try {
        const account = await ceremony();
        localStorage.setItem(PASSKEY_KEY, JSON.stringify({ created: Date.now(), type: 'webauthn' }));
        if (account) localStorage.setItem(REVOCATION_CODE_KEY, account.revocationCode);
        await showRevocationCode();
        if (!hasSession()) { lock(); return; } // the session ended while the person was writing the code
        await onSessionStart();
    } catch (err) {
        console.error('Not signed in:', err);
        const { code, reason } = err instanceof ProviderError ? err : { code: '', reason: '' };
        // The person can confirm with an old passkey: what this browser knows of its wallet stays.
        // Only who had no wallet here can hear too_many_wallets: they try again tomorrow.
        const known = code !== 'account_unknown' && code !== 'too_many_wallets' && hasPasskey();
        showScreen('login');
        showLoginPhase(known ? 'start' : 'create');
        $('login-message').textContent = tr((err as Error).message) + (code !== 'wallet_revoked' ? '' : ' ' + t(reason === 'user'
            ? 'You revoked it.' : 'The wallet provider revoked it. For more information, write to hola@fikua.com.'));
        $('btn-login-reset').classList.toggle('hidden', code !== 'wallet_revoked');
    }
}

// The code is the only way to revoke the wallet when the device is lost. It is shown at
// each start until the person says that they have kept it: the page can close or lock before.
function showRevocationCode(): Promise<void> {
    const code = localStorage.getItem(REVOCATION_CODE_KEY);
    if (!code) return Promise.resolve();
    return new Promise(resolve => {
        const dialog = $('revocation-modal') as HTMLDialogElement;
        $('revocation-code').textContent = code;
        dialog.onclose = () => { $('revocation-code').textContent = ''; resolve(); };
        dialog.oncancel = e => e.preventDefault(); // the Escape key is not an answer
        $('btn-revocation-kept').onclick = () => {
            localStorage.removeItem(REVOCATION_CODE_KEY);
            dialog.close();
        };
        dialog.showModal();
    });
}

function lock(): void {
    endSession();
    consentResolve?.(false); // what waited for an answer gets a no
    consentResolve = null;
    document.querySelectorAll('dialog').forEach(d => { if (d.open) d.close(); });
    showScreen('login');
    showLoginPhase(hasPasskey() ? 'start' : 'create');
}

$('btn-login').addEventListener('click', () => enter('Authenticating...', login));
$('btn-create-passkey').addEventListener('click', () => enter('Setting up passkey...', activate));
$('btn-logout').addEventListener('click', lock);
$('btn-login-reset').addEventListener('click', async () => {
    if (!confirm(t('Delete the credentials and the activity of the revoked wallet? This cannot be undone.'))) return;
    await wipe();
    location.replace(location.pathname);
});

$('btn-login-lost').addEventListener('click', async () => {
    const code = prompt(t('Write the revocation code of the wallet that you lost. That wallet is revoked for ever.'))?.trim();
    if (!code) return;
    $('login-message').textContent = await revokeWithCode(code).then(
        () => t('The wallet that you lost is revoked.'), err => tr((err as Error).message));
});

// Without use for a while, the wallet locks (ARF 3.0, WIAM_16a).
for (const event of ['pointerdown', 'keydown']) document.addEventListener(event, touchSession, { passive: true });
setInterval(() => {
    if (!hasSession() && (screenLogin.classList.contains('hidden') || ($('revocation-modal') as HTMLDialogElement).open)) lock();
}, IDLE_MS / 30);

// =========================================================================
// Credential Display Helpers
// =========================================================================

const CLAIM_LABELS: Record<string, Msg> = {
    given_name: 'Given Name',
    family_name: 'Family Name',
    birth_date: 'Date of Birth',
    birthdate: 'Date of Birth',
    issuing_authority: 'Issuing Authority',
    issuing_country: 'Issuing Country',
    country: 'Country',
    region: 'Region',
    locality: 'Locality',
    vct: 'Credential Type',
    iss: 'Issuer',
    sub: 'Subject',
    iat: 'Issued At',
    exp: 'Expires At',
};

function getCredentialDisplayName(cred: StoredCredential): string {
    if (cred.credentialConfigId) {
        if (cred.credentialConfigId.includes('student-id')) return 'Student ID';
        if (cred.credentialConfigId.includes('mDL')) return 'mDL';
        if (cred.credentialConfigId.includes('pid.mdoc')) return 'PID mdoc';
        if (cred.credentialConfigId.includes('pid')) return 'PID';
        if (cred.name) return cred.name;
        const parts = cred.credentialConfigId.split('.');
        const last = parts[parts.length - 1];
        if (last === '1' && parts.length > 1) return parts[parts.length - 2].toUpperCase();
        return last;
    }
    return cred.vct || t('Credential');
}

function getClaimLabel(key: string): string {
    return CLAIM_LABELS[key] ? t(CLAIM_LABELS[key]) : key.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
}

function formatClaimValue(key: string, value: unknown): string {
    if ((key === 'iat' || key === 'exp') && typeof value === 'number') {
        return formatDate(value * 1000);
    }
    if (Array.isArray(value)) return value.map(v => formatClaimValue('', v)).join(', ');
    if (typeof value === 'object' && value !== null) {
        return Object.entries(value).map(([name, v]) => `${getClaimLabel(name)}: ${formatClaimValue(name, v)}`).join(', ');
    }
    return String(value);
}

// =========================================================================
// Rendering — Credentials
// =========================================================================

const STATUS_TEXTS: Record<Status, { text: Msg; style: string }> = {
    valid: { text: 'VALID', style: 'valid' },
    expired: { text: 'EXPIRED', style: 'revoked' },
    revoked: { text: 'REVOKED', style: 'revoked' },
    suspended: { text: 'SUSPENDED', style: 'pending' },
    unknown: { text: 'NOT CHECKED', style: 'pending' },
};

function statusLabel(status: Status): string {
    const { text, style } = STATUS_TEXTS[status];
    return `<span class="credential-status status--${style}">${t(text)}</span>`;
}

// Reads the status list and writes the label again. The first time that a
// credential is revoked, the wallet keeps it and tells the person (VCR_19).
async function refreshStatus(cred: StoredCredential, place: HTMLElement): Promise<void> {
    const status = await currentStatus(cred);
    const label = place.querySelector('.credential-status');
    if (label) label.outerHTML = statusLabel(status);
    if (status !== 'revoked' || !await markRevoked(cred.id)) return;
    await logActivity('Credential revoked', getCredentialDisplayName(cred), cred.issuerName, 'deleted');
    await renderActivity();
}

async function renderCredentials(): Promise<void> {
    const credentials = await getAllCredentials();
    const list = $('credentials-list');

    if (credentials.length === 0) {
        list.innerHTML = `<div class="empty-state">
            <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="5" width="20" height="14" rx="2"/><line x1="2" y1="10" x2="22" y2="10"/></svg>
            <p>${t('No credentials yet')}</p>
            <span>${t('Tap "Add Credential" to receive your first credential')}</span>
        </div>`;
        return;
    }

    list.innerHTML = '';
    credentials.sort((a, b) => b.issuedAt - a.issuedAt);
    for (const cred of credentials) {
        const card = document.createElement('div');
        card.className = 'credential-card';
        card.dataset.id = cred.id;

        const name = getCredentialDisplayName(cred);
        const issuedDate = cred.metadata?.issuedAt ? formatDate(new Date(cred.metadata.issuedAt).getTime()) : '';
        const previewClaims = ['given_name', 'family_name', 'birth_date', 'birthdate']
            .filter(k => cred.claims[k])
            .map(k => `<span class="claim-value">${esc(String(cred.claims[k]))}</span>`)
            .join(' ');

        card.innerHTML = `
            <div class="credential-header">
                <div class="credential-icon">
                    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
                </div>
                <div class="credential-title">
                    <strong>${esc(name)}</strong>
                    <span>${esc(cred.issuerName || cred.issuer)}</span>
                </div>
                ${statusLabel(knownStatus(cred))}
            </div>
            <div class="credential-details">
                <span>${esc(cred.format || 'dc+sd-jwt')}</span>
                <span>${esc(cred.metadata?.alg || 'ES256')}</span>
                ${issuedDate ? '<span>' + t('Issued:') + ' ' + esc(issuedDate) + '</span>' : ''}
            </div>
            ${previewClaims ? '<div class="credential-claims-preview">' + previewClaims + '</div>' : ''}`;
        card.addEventListener('click', () => showCredentialDetail(cred.id));
        list.appendChild(card);
        void refreshStatus(cred, card);
    }
}

// =========================================================================
// Credential Detail
// =========================================================================

let currentDetailId: string | null = null;

async function showCredentialDetail(credId: string): Promise<void> {
    const cred = await getCredential(credId);
    if (!cred) return;
    currentDetailId = credId;

    const name = getCredentialDisplayName(cred);
    const issuedDate = cred.metadata?.issuedAt ? formatDate(new Date(cred.metadata.issuedAt).getTime()) : t('Unknown');

    $('detail-header').innerHTML = `
        <div class="detail-card">
            <div class="credential-icon credential-icon--lg">
                <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>
            </div>
            <h2>${esc(name)}</h2>
            <p class="detail-issuer">${esc(cred.issuerName || cred.issuer)}</p>
            ${statusLabel(knownStatus(cred))}
        </div>`;

    void refreshStatus(cred, $('detail-header'));

    const skipKeys = new Set(['iss', 'sub', 'iat', 'exp', 'vct']);
    let claimsHtml = '<h3>' + t('Claims') + '</h3><div class="claims-list">';
    for (const [key, value] of Object.entries(cred.claims)) {
        if (skipKeys.has(key)) continue;
        claimsHtml += `<div class="claim-row">
            <span class="claim-label">${esc(getClaimLabel(key))}</span>
            <span class="claim-value">${esc(formatClaimValue(key, value))}</span>
        </div>`;
    }
    claimsHtml += '</div>';
    $('detail-claims').innerHTML = claimsHtml;

    let metaHtml = '<h3>' + t('Metadata') + '</h3><div class="claims-list">';
    const metaItems: [string, string][] = [
        [t('Format'), cred.format || 'dc+sd-jwt'],
        [t('Algorithm'), cred.metadata?.alg || 'ES256'],
        [t('Credential Type'), cred.vct || cred.credentialConfigId || ''],
        [t('Issuer URL'), cred.issuer || ''],
        [t('Issued'), issuedDate],
        [t('Expires'), cred.metadata?.expiresAt ? formatDate(new Date(cred.metadata.expiresAt).getTime()) : t('No expiry')],
        [t('Copies that nobody has seen'), String(unusedCopies(cred))],
    ];
    for (const [label, value] of metaItems) {
        if (!value) continue;
        metaHtml += `<div class="claim-row">
            <span class="claim-label">${esc(label)}</span>
            <span class="claim-value">${esc(value)}</span>
        </div>`;
    }
    metaHtml += '</div>';
    const canRenew = Boolean((await getGrant(cred.grantId))?.refreshToken) && !cred.revoked;
    $('btn-renew-credential').classList.toggle('hidden', !canRenew);
    $('btn-revoke-credential').classList.toggle('hidden', !canRenew);
    $('detail-metadata').innerHTML = metaHtml;

    showScreen('detail');
}

async function deleteCredential(credId: string): Promise<void> {
    const cred = await getCredential(credId);
    if (!cred) return;

    await removeCredential(cred, getCredentialDisplayName(cred));
    await deleteKeys([cred.holderKey, ...(cred.spare ?? []).map(c => c.key)]);
    await cleanGrants();
    await renderCredentials();
    await renderActivity();
    showScreen('wallet');
}

$('btn-back-detail').addEventListener('click', () => showScreen('wallet'));
$('btn-delete-credential').addEventListener('click', () => {
    if (currentDetailId && confirm(t('Delete this credential? This cannot be undone.'))) {
        deleteCredential(currentDetailId);
    }
});

function notice(text: string): void {
    $('wallet-notice').textContent = text;
    $('wallet-notice').classList.toggle('hidden', text === '');
}

const changedText = (cred: StoredCredential, claims: string[]): string =>
    t('The issuer changed data of this credential:') + ' ' + getCredentialDisplayName(cred) + ' (' + claims.map(getClaimLabel).join(', ') + ')';

// An action on the credential that the screen shows. It says how it ended.
function onDetail(button: string, action: (cred: StoredCredential) => Promise<string>): void {
    $(button).addEventListener('click', async () => {
        const cred = currentDetailId ? await getCredential(currentDetailId) : undefined;
        if (!cred) return;
        ($(button) as HTMLButtonElement).disabled = true;
        let text: string;
        try {
            text = await action(cred);
        } catch (err) {
            text = tr((err as Error).message);
        }
        ($(button) as HTMLButtonElement).disabled = false;
        await renderCredentials();
        await renderActivity();
        if (currentDetailId === cred.id && !screenDetail.classList.contains('hidden')) await showCredentialDetail(cred.id);
        $('detail-message').textContent = text;
    });
}

onDetail('btn-renew-credential', async cred => {
    const claims = await renew(cred, getCredentialDisplayName(cred), true,
        warnings => confirm([...warnings.map(w => t(w)), t('Do you want to continue?')].join('\n')));
    return claims.length > 0 ? changedText(cred, claims) : t('The credential is renewed. Its data did not change.');
});

onDetail('btn-revoke-credential', async cred => {
    if (!confirm(t('Revoke this credential? Nobody will accept it any more, in any of its formats. This cannot be undone.'))) return '';
    for (const c of await revokeOwn(cred)) {
        await logActivity('Credential revoked', getCredentialDisplayName(c), c.issuerName, 'deleted');
    }
    return t('The credential is revoked.');
});

// =========================================================================
// Tabs
// =========================================================================

document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
        document.querySelectorAll('.tab').forEach(other => other.classList.remove('active'));
        document.querySelectorAll('.tab-content').forEach(c => c.classList.add('hidden'));
        (tab as HTMLElement).classList.add('active');
        $('tab-' + (tab as HTMLElement).dataset.tab!).classList.remove('hidden');
    });
});

// =========================================================================
// Consent
// =========================================================================

let consentResolve: ((accepted: boolean) => void) | null = null;

// The person can accept when there is something to accept, and after they say
// that they understand the warnings.
let consentReady = true;
let warningsAccepted = true;

function setConsentReady(ready: boolean): void {
    consentReady = ready;
    ($('btn-consent-accept') as HTMLButtonElement).disabled = !consentReady || !warningsAccepted;
}

function showWarnings(warnings: string[]): void {
    warningsAccepted = warnings.length === 0;
    const root = $('consent-warnings');
    root.classList.toggle('hidden', warningsAccepted);
    root.replaceChildren();
    if (!warningsAccepted) {
        const list = document.createElement('ul');
        list.append(...warnings.map(w => Object.assign(document.createElement('li'), { textContent: w })));
        const box = Object.assign(document.createElement('input'), { type: 'checkbox', id: 'consent-understood' });
        box.addEventListener('change', () => { warningsAccepted = box.checked; setConsentReady(consentReady); });
        const label = document.createElement('label');
        label.className = 'choice';
        label.append(box, ' ' + t('I understand the risk and I want to continue'));
        root.append(list, label);
    }
    setConsentReady(true);
}

// Before the wallet asks an issuer that it could not check well (ISSU_24a, ISSU_34a and RPRC_22b).
function showIssuerWarning(name: string, issuerUrl: string, warnings: Msg[]): Promise<boolean> {
    return new Promise(resolve => {
        consentResolve = resolve;
        showFlowPhase('consent');
        setConsentTexts('Check the issuer', 'The wallet has doubts about who issues this credential. Continue only if you know them.', 'Continue');
        showParty(name, issuerUrl);
        $('consent-claims').replaceChildren();
        showWarnings(warnings.map(w => t(w)));
    });
}

function showParty(name: string, more: string, purpose = '', privacyPolicy = ''): void {
    $('consent-issuer').innerHTML = `
        <div class="consent-issuer-info">
            <strong>${esc(name)}</strong>
            <span>${esc(more)}</span>
            ${purpose ? `<p>${esc(t('Purpose'))}: ${esc(purpose)}</p>` : ''}
            ${isHttpUrl(privacyPolicy) ? `<a href="${esc(privacyPolicy)}" target="_blank" rel="noopener noreferrer">${esc(t('Privacy policy of the service'))}</a>` : ''}
        </div>`;
}

// The same screen asks to store a credential and to share one.
function setConsentTexts(title: Msg, sub: Msg, accept: Msg): void {
    document.querySelector('#flow-consent h2')!.textContent = t(title);
    document.querySelector('#flow-consent .flow-sub')!.textContent = t(sub);
    $('btn-consent-accept').textContent = t(accept);
}

function showCredentialConsent(
    received: Received[], issuerUrl: string, issuerMeta: CredentialIssuerMetadata, provider: Provider | undefined,
): Promise<boolean> {
    return new Promise((resolve) => {
        consentResolve = resolve;
        showFlowPhase('consent');
        setConsentTexts('Review Credential', 'The following credential has been issued. Review the details before storing it.', 'Accept & Store');

        showParty(provider?.name ?? issuerMeta.display?.[0]?.name ?? issuerUrl, issuerUrl);
        showWarnings([...new Set(received.flatMap(r => r.warnings))].map(w => t(w)));

        const skipKeys = new Set(['iss', 'sub', 'iat', 'exp', 'vct']);
        const row = (label: string, value: string) => `<div class="consent-claim">
                <span class="consent-claim-label">${esc(label)}</span>
                <span class="consent-claim-value">${esc(value)}</span>
            </div>`;
        // The formats of one credential have the same data: it is shown once.
        const groups = byScope(issuerMeta, received.map(r => r.configId))
            .map(ids => ids.map(id => received.find(r => r.configId === id)!.credential));
        let html = '';
        for (const formats of groups) {
            if (groups.length > 1) html += `<h3>${esc(getCredentialDisplayName(formats[0]))}</h3>`;
            for (const [key, value] of Object.entries(formats[0].claims)) {
                if (!skipKeys.has(key)) html += row(getClaimLabel(key), formatClaimValue(key, value));
            }
            if (formats.length > 1) html += row(t('Formats'), formats.map(c => c.format).join(', '));
        }
        $('consent-claims').innerHTML = html;
    });
}

$('btn-consent-accept').addEventListener('click', () => { if (consentResolve) { consentResolve(true); consentResolve = null; } });
$('btn-consent-reject').addEventListener('click', () => { if (consentResolve) { consentResolve(false); consentResolve = null; } });
$('btn-flow-back').addEventListener('click', () => showScreen('wallet'));
$('btn-flow-done').addEventListener('click', () => showScreen('wallet'));

// =========================================================================
// Tx Code Prompt
// =========================================================================

function promptTxCode(): Promise<string | null> {
    return new Promise((resolve) => {
        const modal = $('txcode-modal') as HTMLDialogElement;
        const input = $('txcode-input') as HTMLInputElement;
        input.value = '';
        modal.showModal();

        const submit = () => { modal.close(); resolve(input.value.trim()); };
        const cancel = () => { modal.close(); resolve(null); };

        $('btn-txcode-submit').onclick = submit;
        $('btn-txcode-cancel').onclick = cancel;
        input.addEventListener('keydown', (e: KeyboardEvent) => { if (e.key === 'Enter') submit(); }, { once: true });
    });
}

// =========================================================================
// Flow Orchestrators
// =========================================================================

async function executeIssuanceFlow(offer: CredentialOffer): Promise<void> {
    const grant = analyzeGrant(offer);
    plog('info', 'Issuer: ' + offer.credential_issuer + ' | Configs: ' + offer.credential_configuration_ids.join(', ') + ' | Grant: ' + grant.type);
    await startIssuance(offer.credential_issuer, () => offer.credential_configuration_ids, offer, grant);
}

// An issuance, from an offer or because the person asks for a credential.
async function startIssuance(
    issuerUrl: string, choose: (meta: CredentialIssuerMetadata) => string[], offer: CredentialOffer | null, grant: GrantInfo,
    known?: CheckedIssuer,
): Promise<void> {
    showScreen('flow');
    showFlowPhase('processing');
    let provider: Provider | undefined;
    let configIds = offer?.credential_configuration_ids ?? [];
    let registration: CheckedRegistration | null = null;
    try {
        updateFlowStatus('Fetching issuer metadata...');
        const issuer = known ?? await fetchIssuer(issuerUrl);
        const { meta } = issuer;
        registration = issuer.checked;
        plog('ok', 'Issuer metadata OK — credential_endpoint: ' + meta.credential_endpoint);
        configIds = supportedConfigs(meta, choose(meta));
        provider = providerOf(issuer);
        const warnings = issuerWarnings(issuer, configIds);
        if (warnings.length > 0) {
            warnings.forEach(w => plog('info', 'Issuer: ' + w));
            const name = provider?.name ?? issuer.party?.name ?? meta.display?.[0]?.name ?? issuerUrl;
            if (!await showIssuerWarning(name, issuerUrl, warnings)) {
                await logIssuance(issuerUrl, provider, configIds, 0, 'The person did not trust the issuer');
                await renderActivity();
                if (hasSession()) showScreen('wallet');
                return;
            }
            showFlowPhase('processing');
        }
        const authServerUrl = resolveAuthServerUrl(meta, issuerUrl);
        const authMeta = await fetchAuthServerMetadata(authServerUrl);
        plog('ok', 'Auth metadata OK (' + authServerUrl + ') — token_endpoint: ' + authMeta.token_endpoint);

        const flow: AuthFlowState = {
            offer, issuerMeta: meta, authMeta, configIds, state: generateRandomString(16), codeVerifier: '',
            isHaip: !!authMeta.dpop_signing_alg_values_supported?.length,
            clientId: WALLET_BASE, redirectUri: WALLET_BASE + '/', issuerUrl, authServerUrl, provider,
        };
        if (flow.isHaip) {
            updateFlowStatus('Generating cryptographic keys...');
            const keys = await newGrant();
            flow.grantId = keys.id;
            flow.wia = await attestationFor(keys, flow.clientId, meta);
        }
        await (grant.type === 'pre-authorized_code' ? executePreAuthFlow(flow, grant) : executeAuthCodeFlow(flow, grant));
    } catch (err) {
        showFlowError((err as Error).message);
        await logIssuance(issuerUrl, provider, configIds, 0, (err as Error).message, registration);
        await renderActivity();
    }
}

const logIssuance = (
    issuerUrl: string, provider: Provider | undefined, configIds: string[], issued: number, reason?: string, checked?: CheckedRegistration | null,
) => logActivity(reason === undefined ? 'Credential received' : 'Issuance failed', configIds.map(getClaimLabel).join(', '), provider?.name ?? issuerUrl,
    reason === undefined ? 'issued' : 'failed', reason, issuance({
        issuer: issuerUrl, provider, types: configIds, asked: configIds.length, issued, byPerson: true, reason, registration: checked?.registration,
    }));

async function authOf(flow: AuthFlowState, endpoint: string) {
    const grant = await getGrant(flow.grantId);
    if (!flow.isHaip) return undefined;
    if (!grant || !flow.wia) throw new Error('No flow state found for authorization callback');
    return clientAuth(grant, flow.wia, flow.clientId, flow.authServerUrl, endpoint);
}

async function executePreAuthFlow(flow: AuthFlowState, grant: GrantInfo): Promise<void> {
    const tokenParams: Record<string, string> = { grant_type: PRE_AUTH_GRANT, 'pre-authorized_code': getPreAuthCode(grant) };
    if (getPreAuthTxCode(grant)) {
        const txCode = await promptTxCode();
        if (!txCode) { showScreen('wallet'); return; }
        tokenParams.tx_code = txCode;
    }
    await finishIssuance(flow, tokenParams);
}

async function executeAuthCodeFlow(flow: AuthFlowState, grant: GrantInfo): Promise<void> {
    const { authMeta, clientId, issuerUrl, state } = flow;
    updateFlowStatus('Generating PKCE challenge...');
    const pkce = await generatePkce();
    flow.codeVerifier = pkce.code_verifier;

    // With issuer_state the issuer finds the issuance that it already prepared,
    // and it does not ask the person who they are.
    const issuerState = (grant.data as AuthCodeGrant).issuer_state;
    const request: Record<string, string> = {
        client_id: clientId, redirect_uri: flow.redirectUri, response_type: 'code', scope: scopeOf(flow.issuerMeta, flow.configIds),
        state, code_challenge: pkce.code_challenge, code_challenge_method: 'S256',
        ...(issuerState ? { issuer_state: issuerState } : {}),
    };
    let query = request;
    const parEndpoint = authMeta.pushed_authorization_request_endpoint;
    if (parEndpoint) {
        updateFlowStatus('Sending authorization request...');
        const { request_uri } = await pushAuthorizationRequest(parEndpoint, request, await authOf(flow, parEndpoint));
        query = { request_uri, client_id: clientId };
    }

    // Save flow state for callback. The keys are in the key store, not here.
    sessionStorage.setItem(AUTH_FLOW_KEY, JSON.stringify(flow));

    // authorization_endpoint comes from the issuer's metadata, which the
    // credential offer points to: never navigate to a non-http(s) URL
    // (javascript:, data:), which would run script in the wallet's origin.
    const authorizeUrl = (authMeta.authorization_endpoint ?? (issuerUrl + '/oid4vci/v1/authorize')) + '?' + new URLSearchParams(query);
    if (!isHttpUrl(authorizeUrl)) {
        showFlowError('Invalid authorization endpoint in the issuer metadata');
        return;
    }
    window.location.href = authorizeUrl;
}

async function finishIssuance(flow: AuthFlowState, tokenParams: Record<string, string>): Promise<void> {
    updateFlowStatus('Requesting access token...');
    const { issuerMeta, authMeta, issuerUrl, clientId, provider } = flow;
    const token = await requestToken(authMeta.token_endpoint, tokenParams, await authOf(flow, authMeta.token_endpoint));
    plog('ok', 'Token OK — type: ' + token.token_type);

    const grant = await getGrant(flow.grantId);
    if (grant && token.refresh_token) {
        await saveGrant({ ...grant, refreshToken: token.refresh_token, issuerUrl, authServerUrl: flow.authServerUrl, clientId });
    }
    await receiveCredentials({
        meta: issuerMeta, issuerUrl, clientId, token, provider,
        dpopKey: grant?.dpopKey ?? null, ...(token.refresh_token ? { grantId: grant?.id } : {}),
    }, flow.configIds);
}

async function handleAuthCallback(params: URLSearchParams): Promise<void> {
    showScreen('flow');
    const flowStateJson = sessionStorage.getItem(AUTH_FLOW_KEY);
    sessionStorage.removeItem(AUTH_FLOW_KEY);
    if (!flowStateJson) { showFlowError('No flow state found for authorization callback'); return; }

    const flowState: AuthFlowState = JSON.parse(flowStateJson);

    showFlowPhase('processing');

    try {
        await finishIssuance(flowState, {
            grant_type: 'authorization_code', code: authorizationCode(params, flowState),
            redirect_uri: flowState.redirectUri, code_verifier: flowState.codeVerifier,
        });
    } catch (err) {
        showFlowError((err as Error).message);
        await logIssuance(flowState.issuerUrl, flowState.provider, flowState.configIds, 0, (err as Error).message);
        await renderActivity();
    }
}

// receiveCredentials asks for each credential, with keys of its own, and
// stores them all or none, as the person says. One that is not correct does not
// stop the others.
async function receiveCredentials(from: Issuance, configIds: string[]): Promise<void> {
    const { meta, issuerUrl, token, provider } = from;
    const received: Received[] = [];
    const failures: { configId: string; error: Error }[] = [];
    for (const configId of configIds) {
        try {
            received.push(await receiveCredential(from, configId, updateFlowStatus));
        } catch (err) {
            failures.push({ configId, error: err as Error });
        }
    }
    if (received.length === 0) throw failures[0].error;
    for (const { configId, error } of failures) await logIssuance(issuerUrl, provider, [configId], 0, error.message);

    const accepted = await showCredentialConsent(received, issuerUrl, meta, provider);
    for (const { credential, configId, notificationId } of received) {
        if (accepted) {
            await saveCredential(credential);
            restored(credential);
            const name = credentialConfig(meta, configId).credential_metadata?.display?.[0]?.name ?? getClaimLabel(configId);
            await logActivity('Credential received', name, credential.issuerName, 'issued', undefined, issuance({
                issuer: issuerUrl, provider, types: [credential.vct], asked: 1, issued: 1, byPerson: true,
            }));
        } else {
            await deleteKeys([credential.holderKey, ...(credential.spare ?? []).map(c => c.key)]);
        }
        await notifyIssuer(accepted ? 'credential_accepted' : 'credential_deleted', meta, token, notificationId);
    }
    if (accepted) await renderCredentials();
    else await logIssuance(issuerUrl, provider, configIds, 0, 'The person did not want the credential');
    renderToRestore(askAgain);
    await cleanGrants();
    await renderActivity();
    if (hasSession()) showScreen('wallet');
}

// =========================================================================
// Add Credential (Wallet-Initiated)
// =========================================================================

async function showAddCredentialModal(): Promise<void> {
    const modal = $('add-credential-modal') as HTMLDialogElement;
    const loading = $('add-credential-loading');
    const listEl = $('add-credential-list');
    const errorEl = $('add-credential-error');

    loading.classList.remove('hidden');
    listEl.classList.add('hidden');
    errorEl.classList.add('hidden');
    modal.showModal();

    try {
        const issuer = await fetchIssuer(ISSUER_BASE);
        const { meta } = issuer;
        const configs = meta.credential_configurations_supported ?? {};
        const groups = byScope(meta, Object.keys(configs));
        if (groups.length === 0) throw new Error('No credential configurations available');

        listEl.innerHTML = '';
        for (const configIds of groups) {
            const [configId] = configIds;
            const config = configs[configId];
            const display = config.credential_metadata?.display?.[0];
            const name = display?.name ?? configId;
            const desc = display?.description ?? config.format ?? '';

            const item = document.createElement('button');
            item.className = 'add-credential-item';
            item.innerHTML = `
                <div class="add-credential-info">
                    <strong>${esc(name)}</strong>
                    <span>${esc(desc)}</span>
                </div>
                <span class="add-credential-format">${esc(configIds.map(id => configs[id].format).join(', '))}</span>`;
            item.addEventListener('click', () => {
                modal.close();
                void startIssuance(ISSUER_BASE, () => configIds, null, { type: 'authorization_code', data: {} }, issuer);
            });
            listEl.appendChild(item);
        }

        loading.classList.add('hidden');
        listEl.classList.remove('hidden');
    } catch (err) {
        loading.classList.add('hidden');
        errorEl.classList.remove('hidden');
        $('add-credential-error-msg').textContent = tr((err as Error).message);
    }
}

// A credential of the other wallet of the person: its issuer issues it again.
function askAgain({ supplyPointURL, credentialIdentifier: type }: CredentialInfo): Promise<void> {
    return startIssuance(supplyPointURL, meta => {
        const configs = meta.credential_configurations_supported;
        const ids = Object.keys(configs).filter(id => (configs[id].vct ?? configs[id].doctype) === type);
        if (ids.length === 0) throw new Error('This issuer does not have the credential any more.' satisfies Msg);
        return ids;
    }, null, { type: 'authorization_code', data: {} });
}

$('btn-add-credential').addEventListener('click', () => showAddCredentialModal());
$('btn-close-add').addEventListener('click', () => ($('add-credential-modal') as HTMLDialogElement).close());

// =========================================================================
// QR Scanner
// =========================================================================

const qrModal = $('qr-modal') as HTMLDialogElement;
const qrVideo = $('qr-video') as HTMLVideoElement;
let scanController: AbortController | null = null;

$('btn-scan').addEventListener('click', () => { qrModal.showModal(); startCamera(); });
$('btn-close-qr').addEventListener('click', closeQrModal);
qrModal.addEventListener('close', stopScanner);

$('btn-qr-submit').addEventListener('click', () => {
    const input = ($('qr-url-input') as HTMLInputElement).value.trim();
    if (!input) return;
    closeQrModal();
    handleOfferUri(input);
});

function startCamera(): void {
    const fallback = document.querySelector('.qr-fallback') as HTMLElement;
    const status = document.querySelector('.qr-scan-status') as HTMLElement;

    if (fallback) fallback.classList.add('hidden');
    if (status) { status.textContent = t('Scanning...'); status.classList.remove('hidden'); }

    scanController = startScanning(qrVideo, {
        onResult: (result) => {
            if (status) status.classList.add('hidden');
            closeQrModal();
            handleOfferUri(result.data);
        },
        onStatus: (msg) => {
            if (msg === 'Camera not available') {
                if (fallback) fallback.classList.remove('hidden');
                if (status) status.classList.add('hidden');
            } else if (status) {
                status.textContent = msg;
            }
        },
    });
}

function stopScanner(): void {
    if (scanController) { scanController.abort(); scanController = null; }
    const status = document.querySelector('.qr-scan-status') as HTMLElement;
    if (status) status.classList.add('hidden');
}

function closeQrModal(): void { stopScanner(); qrModal.close(); }

// =========================================================================
// OID4VP — Presentation Flow
// =========================================================================

async function handlePresentationRequest(uri: string): Promise<void> {
    plog('info', 'OID4VP presentation request detected');
    showScreen('flow');
    showFlowPhase('processing');

    // What goes to the activity, also when nothing is sent (DASH_02 and DASH_03).
    let asker: Verifier | null = null;
    let checked: CheckedRegistration | null = null;
    let asked: ClaimInfo[] = [];
    let given: ClaimInfo[] = [];
    let names: string[] = [];
    const log = async (action: Msg, type: 'presented' | 'refused' | 'failed', reason?: string) => {
        await logActivity(action, names.join(', ') || asked.map(c => c.credentialIdentifier).join(', '),
            checked?.registration.name ?? asker?.name ?? '', type, reason,
            presentation(asker, checked?.registration ?? null, asked, given, reason));
        await renderActivity();
    };
    const refuse = async (reason: string) => {
        showFlowError(reason);
        await log('Request refused', 'refused', reason);
    };

    try {
        // 1. Parse URI params
        const search = uri.includes('?') ? uri.substring(uri.indexOf('?')) : '';
        const params = new URLSearchParams(search);
        const requestUri = params.get('request_uri');
        const clientId = params.get('client_id') || '';

        if (!requestUri) {
            showFlowError('Missing request_uri in OID4VP request');
            return;
        }

        // 2. Fetch Authorization Request (Request Object)
        updateFlowStatus('Fetching verification request...');
        const { authReq, verifier } = await fetchRequestObject(decodeURIComponent(requestUri));
        asker = verifier;
        asked = requested(authReq.dcql_query);
        plog('ok', 'Authorization Request received');
        plog('ok', 'Verifier in the trusted list: ' + verifier.name + ' (' + authReq.client_id + ')');

        // 2b. The client_id in the outer authorization request parameters MUST
        // match the client_id inside the signed request object (OID4VP §5).
        // Reject the request on mismatch — do not present.
        if (clientId && clientId !== authReq.client_id) {
            await refuse('Rejected: client_id in the request does not match the signed request object');
            return;
        }

        // 2c. redirect_uri MUST NOT be present with response_uri (OID4VP §8.2).
        // Reject the request — do not present.
        if (authReq.redirect_uri) {
            await refuse('Rejected: redirect_uri must not be present with direct_post');
            return;
        }

        // 2d. If the request carries transaction_data, every entry's "type" must
        // be one the wallet supports (OID4VP §5). The wallet supports none, so
        // any transaction_data entry is rejected — do not present.
        if (authReq.transaction_data && authReq.transaction_data.length > 0) {
            await refuse('Rejected: unsupported transaction_data type');
            return;
        }

        // 3. What the wallet can answer (DCQL).
        updateFlowStatus('Searching for matching credential...');
        const plan = await planWithUsable(authReq.dcql_query);
        plog('ok', 'The wallet can answer: ' + [...plan.candidates.keys()].join(', '));

        // 4. The person sees what goes, and chooses.
        const registration = await checkRegistration(authReq.verifier_info, verifier);
        if (typeof registration === 'string') plog('info', registration);
        else checked = registration;
        const chosen = await showPresentationConsent(plan, verifier, registration, authReq.dcql_query);
        if (!chosen) {
            plog('info', 'User declined presentation');
            await log('Request refused', 'refused', 'The person did not want to share');
            if (hasSession()) showScreen('wallet');
            return;
        }
        names = [...chosen.values()].map(c => getCredentialDisplayName(c.credential));

        // 5. Build VP Token
        showFlowPhase('processing');
        updateFlowStatus('Building VP Token...');
        const vpToken = await buildAnswer(authReq, chosen);
        plog('ok', 'VP Token built for: ' + Object.keys(vpToken).join(', '));

        // 6. Submit to verifier
        updateFlowStatus('Sending presentation to verifier...');
        given = presented(chosen.values());
        const res = await submitPresentation(authReq, vpToken);
        if (!res.ok) {
            const err = await res.json().catch(() => ({} as Record<string, string>));
            throw new Error('Presentation submission failed: ' + ((err as Record<string, string>).error_description || (err as Record<string, string>).error || res.status));
        }
        plog('ok', 'Presentation submitted successfully');

        // The verifier MAY return a redirect_uri in the response JSON (OID4VP
        // §8.2). When present, the wallet MUST send the user agent there.
        const responseBody = await res.json().catch(() => ({} as Record<string, string>));
        const redirectUri = (responseBody as Record<string, string>).redirect_uri;

        // 7. Log activity + show success
        await log('Credential presented', 'presented');
        for (const { credential } of chosen.values()) await copyWasSeen(credential.id);
        updateFlowStatus('Presentation complete!');

        if (redirectUri) {
            // The verifier controls this value: never navigate to a
            // non-http(s) URL (javascript:, data:), which would run script
            // in the wallet's origin.
            if (!isHttpUrl(redirectUri)) {
                showFlowError('The data was sent, but the verifier returned an invalid address to continue');
                return;
            }
            plog('ok', 'Verifier returned redirect_uri, navigating there');
            window.location.assign(redirectUri);
            return;
        }

        // No redirect: the verifier's page goes on by itself (on this
        // device in another tab, or on another device). Say so, and stay.
        showFlowPhase('done');
        await renewCredentials();

    } catch (err) {
        if (err instanceof UntrustedVerifierError) {
            plog('error', err.message);
            await refuse('The identity of who asks for your data could not be verified. The request is not trustworthy. No data was sent.');
            return;
        }
        if (err instanceof NoMatchError) {
            showFlowError(err.held
                ? 'Your credential does not have all the data asked for. No data was sent. Type:'
                : 'No matching credential found for type:', err.types.join(', '));
            await log('Presentation failed', 'failed', err.held ? 'The credential does not have all the data' : 'No credential of the type');
            return;
        }
        if (err instanceof InvalidQueryError) plog('error', 'Invalid DCQL query');
        const message = err instanceof Error ? err.message : 'Presentation failed';
        showFlowError(message);
        await log('Presentation failed', 'failed', message);
    }
}

// Leaves out what is expired or revoked: the verifier would refuse it. Only the
// lists of the credentials that answer the request are read: the other issuers
// do not learn that the person is sharing something.
async function planWithUsable(query: DcqlQuery | undefined): Promise<Plan> {
    const held = await getAllCredentials();
    const answers = [...(await planPresentation(query, held)).candidates.values()].flat().map(c => c.credential);
    const statuses = new Map(await Promise.all(answers.map(async c => [c.id, await currentStatus(c)] as const)));
    const usable = held.filter(c => !['expired', 'revoked', 'suspended'].includes(statuses.get(c.id) ?? ''));
    try {
        return await planPresentation(query, usable);
    } catch (err) {
        if (!(err instanceof NoMatchError)) throw err;
        throw new Error('Your credential has expired, or the issuer revoked or suspended it. No data was sent.' satisfies Msg);
    }
}

// What the person should know before they share (RPRC_16, RPRC_18, RPRC_21 and EDP_07).
function presentationWarnings(
    verifier: Verifier, registration: CheckedRegistration | Msg, query: DcqlQuery | undefined, chosen: Map<string, Candidate>,
): string[] {
    const warnings = verifier.warnings.map(w => t(w));
    const checked = typeof registration === 'string' ? null : registration;
    if (typeof registration === 'string') warnings.push(t(registration));
    const extra = checked && query ? notRegistered(checked.registration, query) : [];
    if (extra.length > 0) {
        warnings.push(t('It asks for more data than it registered:') + ' ' + extra.map(({ type, name }) => name ? getClaimLabel(name) : type).join(', '));
    }
    for (const { credential } of chosen.values()) {
        if (allows(credential.disclosurePolicy, checked)) continue;
        warnings.push(t('The issuer of this credential did not authorise this service to see it:') + ' ' + getCredentialDisplayName(credential));
    }
    return [...new Set(warnings)];
}

// Null when the person declines.
function showPresentationConsent(
    plan: Plan, verifier: Verifier, registration: CheckedRegistration | Msg, query: DcqlQuery | undefined,
): Promise<Map<string, Candidate> | null> {
    return new Promise((resolve) => {
        let chosen = new Map<string, Candidate>();
        consentResolve = accepted => resolve(accepted ? chosen : null);
        showFlowPhase('consent');
        setConsentTexts('Share Credential', 'The verifier will receive exactly this data.', 'Share');
        const registered = typeof registration === 'string' ? undefined : registration.registration;
        showParty(registered?.name ?? verifier.name, registered?.service_name ?? verifier.organization,
            textIn(currentLang(), registered?.purpose), registered?.privacy_policy ?? '');

        let shown = '';
        drawPresentationConsent($('consent-claims'), plan, {
            credential: getCredentialDisplayName,
            detail: c => c.issuerName + ' · ' + formatDate(c.issuedAt),
            label: getClaimLabel,
            value: formatClaimValue,
        }, now => {
            chosen = now;
            // Other warnings have to be read again. The same ones stay accepted.
            const warnings = presentationWarnings(verifier, registration, query, now);
            if (warnings.join('\n') !== shown || shown === '') showWarnings(warnings);
            shown = warnings.join('\n');
            setConsentReady(now.size > 0);
        });
    });
}

// Asks for more copies of what has few left. The person is not asked.
async function renewCredentials(): Promise<void> {
    if (!hasSession()) return;
    await renewAll(getCredentialDisplayName, (cred, claims) => notice(changedText(cred, claims)));
    await renderCredentials();
    await renderActivity();
}

function handleOfferUri(uri: string): void {
    plog('info', 'QR/URI received: ' + uri.substring(0, 120) + (uri.length > 120 ? '...' : ''));

    // OID4VP presentation request
    if (isPresentationRequest(uri)) {
        handlePresentationRequest(uri);
        return;
    }

    const search = uri.includes('?') ? uri.substring(uri.indexOf('?')) : '';
    const params = new URLSearchParams(search);
    const offerData = parseCredentialOfferFromUrl(params);
    if (offerData) {
        plog('ok', 'Credential offer parsed (' + offerData.source + ')');
        processOffer(offerData);
    } else if (uri.startsWith('http://') || uri.startsWith('https://')) {
        // Fallback: treat bare HTTP URL as a credential_offer_uri (by_reference)
        plog('info', 'Treating as direct credential_offer_uri');
        processOffer({ offerUri: uri, source: 'by_reference' });
    } else {
        plog('error', 'No credential_offer or credential_offer_uri found in URI');
    }
}

async function processOffer(offerData: OfferData): Promise<void> {
    let offer: CredentialOffer;
    if (offerData.source === 'by_reference' && offerData.offerUri) {
        offer = await fetchCredentialOffer(offerData.offerUri);
    } else {
        offer = offerData.offer!;
    }
    await executeIssuanceFlow(offer);
}

// =========================================================================
// PWA Install
// =========================================================================

const INSTALL_DISMISSED_KEY = 'fikua-install-dismissed';

let deferredInstallPrompt: BeforeInstallPromptEvent | null = null;

interface BeforeInstallPromptEvent extends Event {
    prompt(): Promise<void>;
    userChoice: Promise<{ outcome: string }>;
}

function isIosSafari(): boolean {
    const ua = navigator.userAgent;
    return /iPad|iPhone|iPod/.test(ua) && !('MSStream' in window);
}

function isStandalone(): boolean {
    return window.matchMedia('(display-mode: standalone)').matches
        || ('standalone' in navigator && (navigator as unknown as { standalone: boolean }).standalone);
}

function showInstallBanner(): void {
    if (isStandalone() || sessionStorage.getItem(INSTALL_DISMISSED_KEY)) return;
    const banner = $('install-banner');
    banner.classList.remove('hidden');
}

// Chromium browsers: capture beforeinstallprompt
window.addEventListener('beforeinstallprompt', (e) => {
    e.preventDefault();
    deferredInstallPrompt = e as BeforeInstallPromptEvent;
    showInstallBanner();
});

// iOS Safari: show instructions instead of install button (both in banner and login phase)
if (isIosSafari() && !isStandalone()) {
    $('install-banner-text').textContent = t('Tap the Share button, then "Add to Home Screen"');
    $('btn-install').classList.add('hidden');
    showInstallBanner();
    // Login install phase: show iOS instructions, hide install button
    $('btn-login-install').classList.add('hidden');
    $('login-install-ios').classList.remove('hidden');
}

// Wallet screen install banner
$('btn-install').addEventListener('click', async () => {
    if (!deferredInstallPrompt) return;
    deferredInstallPrompt.prompt();
    const { outcome } = await deferredInstallPrompt.userChoice;
    deferredInstallPrompt = null;
    if (outcome === 'accepted') {
        $('install-banner').classList.add('hidden');
    }
});

$('btn-install-dismiss').addEventListener('click', () => {
    $('install-banner').classList.add('hidden');
    sessionStorage.setItem(INSTALL_DISMISSED_KEY, '1');
});

// Login screen install phase
$('btn-login-install').addEventListener('click', async () => {
    if (!deferredInstallPrompt) return;
    deferredInstallPrompt.prompt();
    const { outcome } = await deferredInstallPrompt.userChoice;
    deferredInstallPrompt = null;
    if (outcome === 'accepted') {
        showLoginPhase('create');
    }
});

$('btn-skip-install').addEventListener('click', () => {
    showLoginPhase('create');
});

// =========================================================================
// Session Start
// =========================================================================

async function onSessionStart(): Promise<void> {
    $('greeting').textContent = t('Hello,');
    await renderCredentials();
    await renderActivity();

    const pendingCallback = sessionStorage.getItem(PENDING_CALLBACK_KEY);
    if (pendingCallback) {
        sessionStorage.removeItem(PENDING_CALLBACK_KEY);
        await handleAuthCallback(new URLSearchParams(pendingCallback));
        return;
    }

    const pendingOffer = sessionStorage.getItem(PENDING_OFFER_KEY);
    if (pendingOffer) {
        sessionStorage.removeItem(PENDING_OFFER_KEY);
        await executeIssuanceFlow(JSON.parse(pendingOffer));
        return;
    }

    const pendingPresentation = sessionStorage.getItem(PENDING_PRESENTATION_KEY);
    if (pendingPresentation) {
        sessionStorage.removeItem(PENDING_PRESENTATION_KEY);
        await handlePresentationRequest(pendingPresentation);
        return;
    }

    showScreen('wallet');
    void renewCredentials();
}

// =========================================================================
// Initialization
// =========================================================================

async function init(): Promise<void> {
    await openDb();
    // The wallet opens also when this clean-up fails: it tries again next time.
    await forgetIssuanceTokens().catch(err => console.warn('Clean-up failed:', err));
    const flow = JSON.parse(sessionStorage.getItem(AUTH_FLOW_KEY) ?? 'null') as AuthFlowState | null;
    await cleanGrants(flow?.grantId).catch(err => console.warn('Clean-up failed:', err));
    initActivity(getClaimLabel);
    initWalletTab({
        nameOf: getCredentialDisplayName, ask: askAgain,
        redraw: async () => { await renderCredentials(); await renderActivity(); },
    });
    applyPrivacy();
    // The page was loaded again before the person kept the code.
    if (hasSession()) await showRevocationCode();

    const params = new URLSearchParams(window.location.search);

    // Handle auth code callback
    if (params.has('code') || params.has('error')) {
        window.history.replaceState({}, '', window.location.pathname);
        if (hasSession()) {
            await renderCredentials();
            await handleAuthCallback(params);
            return;
        }
        // The person took longer than the session: first they confirm who they are.
        sessionStorage.setItem(PENDING_CALLBACK_KEY, params.toString());
    }

    // Handle an OID4VP request in the URL: a web app cannot receive the
    // openid4vp:// scheme, so a verifier links to the wallet's own URL with
    // the same query (client_id and request_uri).
    const presentationUri = presentationRequestFromUrl(params);
    if (presentationUri) {
        window.history.replaceState({}, '', window.location.pathname);
        if (hasSession()) {
            await onSessionStart();
            await handlePresentationRequest(presentationUri);
            return;
        }
        sessionStorage.setItem(PENDING_PRESENTATION_KEY, presentationUri);
    }

    // Handle credential offer in URL
    const offerData = parseCredentialOfferFromUrl(params);
    if (offerData) {
        window.history.replaceState({}, '', window.location.pathname);
        if (hasSession()) {
            await onSessionStart();
            await processOffer(offerData);
            return;
        } else {
            if (offerData.source === 'by_value' && offerData.offer) {
                sessionStorage.setItem(PENDING_OFFER_KEY, JSON.stringify(offerData.offer));
            } else if (offerData.offerUri) {
                const offer = await fetchCredentialOffer(offerData.offerUri);
                sessionStorage.setItem(PENDING_OFFER_KEY, JSON.stringify(offer));
            }
        }
    }

    if (hasSession()) {
        await onSessionStart();
    } else {
        showScreen('login');
        if (hasPasskey()) {
            showLoginPhase('start');
        } else if (!isStandalone()) {
            showLoginPhase('install');
        } else {
            showLoginPhase('create');
        }
    }
}

init().catch(err => console.error('Wallet init error:', err));
