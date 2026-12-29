import './style.css';
import './brand/brand.css';

import { initI18n, t, tr, type Msg } from './i18n';
import {
    ISSUER_BASE, WALLET_BASE, PASSKEY_KEY, SESSION_KEY, USER_KEY,
    PRIVACY_KEY, AUTH_FLOW_KEY, PENDING_OFFER_KEY, PENDING_PRESENTATION_KEY, PRE_AUTH_GRANT,
} from './constants';
import { esc, formatTime, formatDate, generateRandomString, isHttpUrl } from './utils';
import {
    generateHolderKeyPair, generateExtractableKeyPair, generatePkce,
    exportKeyPair, exportPublicJwk, importKeyPair,
} from './crypto';
import { openDb, saveCredential, getCredential, getAllCredentials, removeCredential, forgetIssuanceTokens, markRevoked, logActivity, getAllActivity } from './storage';
import { getPrfWiaKeyPair } from './prf';
import { checkReceived } from './received';
import { currentStatus, knownStatus, type Status } from './status';
import { parseSdJwt, sdJwtClaims } from './sdjwt';
import { parseMdoc } from './mdoc';
import { InvalidQueryError, NoMatchError, planPresentation, type Candidate, type Plan } from './dcql';
import { drawPresentationConsent } from './presentationConsent';
import { startScanning } from './qr-scanner';
import {
    parseCredentialOfferFromUrl, presentationRequestFromUrl, isPresentationRequest, fetchCredentialOffer,
    fetchIssuerMetadata, fetchAuthServerMetadata, resolveAuthServerUrl,
    byScope, credentialConfig, credentialEncryption, checkCredentialType, authorizationCode, scopeOf, supportedConfigs,
    analyzeGrant, requestToken, requestNonce,
    buildProofJwt, requestCredential, notifyIssuer,
    buildDpopProof, obtainWia, generateWiaPop,
    pushAuthorizationRequest, getPreAuthCode, getPreAuthTxCode,
    fetchRequestObject, buildAnswer, submitPresentation,
} from './protocol';
import { UntrustedVerifierError, type Verifier } from './trust';
import type {
    CredentialOffer, CredentialIssuerMetadata, AuthServerMetadata,
    CredentialResponse, GrantInfo, OfferData, StoredCredential, TokenResponse,
    AuthFlowState, AuthCodeGrant, DcqlQuery,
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

function hasPasskey(): boolean { return !!localStorage.getItem(PASSKEY_KEY); }
function hasSession(): boolean { return !!sessionStorage.getItem(SESSION_KEY); }

function startSession(): void {
    sessionStorage.setItem(SESSION_KEY, Date.now().toString());
    localStorage.setItem(USER_KEY, JSON.stringify({ name: 'Wallet User' }));
}

function endSession(): void { sessionStorage.removeItem(SESSION_KEY); }

async function createPasskey(): Promise<void> {
    showLoginPhase('loading');
    (document.querySelector('.login-status') as HTMLElement).textContent = t('Setting up passkey...');
    try {
        if (window.PublicKeyCredential) {
            const challenge = crypto.getRandomValues(new Uint8Array(32));
            const credential = await navigator.credentials.create({
                publicKey: {
                    challenge,
                    rp: { name: 'Fikua Ohvea Wallet', id: window.location.hostname },
                    user: {
                        id: crypto.getRandomValues(new Uint8Array(16)),
                        name: 'wallet@fikua.com',
                        displayName: 'Fikua Wallet User',
                    },
                    pubKeyCredParams: [
                        { alg: -7, type: 'public-key' },
                        { alg: -257, type: 'public-key' },
                    ],
                    authenticatorSelection: {
                        authenticatorAttachment: 'platform',
                        userVerification: 'required',
                        residentKey: 'preferred',
                    },
                    timeout: 60000,
                    // Enable the PRF extension so this passkey can later derive
                    // the WIA proof-of-possession key (hardware-bound).
                    extensions: { prf: {} } as AuthenticationExtensionsClientInputs,
                },
            }) as PublicKeyCredential;
            localStorage.setItem(PASSKEY_KEY, JSON.stringify({
                created: Date.now(),
                credentialId: btoa(String.fromCharCode(...new Uint8Array(credential.rawId))),
                type: 'webauthn',
            }));
        } else {
            localStorage.setItem(PASSKEY_KEY, JSON.stringify({ created: Date.now(), type: 'simulated' }));
        }
        startSession();
        await onSessionStart();
    } catch (err) {
        console.error('Passkey creation failed:', err);
        showLoginPhase('create');
    }
}

async function authenticatePasskey(): Promise<void> {
    showLoginPhase('loading');
    (document.querySelector('.login-status') as HTMLElement).textContent = t('Authenticating...');
    try {
        if (window.PublicKeyCredential) {
            const challenge = crypto.getRandomValues(new Uint8Array(32));
            const credential = await navigator.credentials.get({
                publicKey: {
                    challenge,
                    rpId: window.location.hostname,
                    userVerification: 'required',
                    timeout: 60000,
                },
            }) as PublicKeyCredential;
            if (!hasPasskey()) {
                localStorage.setItem(PASSKEY_KEY, JSON.stringify({
                    created: Date.now(),
                    credentialId: btoa(String.fromCharCode(...new Uint8Array(credential.rawId))),
                    type: 'webauthn',
                }));
            }
        }
        startSession();
        await onSessionStart();
    } catch (err) {
        console.error('Authentication failed:', err);
        showLoginPhase('create');
    }
}

$('btn-login').addEventListener('click', () => authenticatePasskey());
$('btn-create-passkey').addEventListener('click', createPasskey);
$('btn-logout').addEventListener('click', () => {
    endSession();
    showScreen('login');
    showLoginPhase(hasPasskey() ? 'start' : 'create');
});

// =========================================================================
// Credential Display Helpers
// =========================================================================

const CLAIM_LABELS: Record<string, Msg> = {
    given_name: 'Given Name',
    family_name: 'Family Name',
    birth_date: 'Date of Birth',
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
        const previewClaims = ['given_name', 'family_name', 'birth_date']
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
// Rendering — Activity
// =========================================================================

async function renderActivity(): Promise<void> {
    const activities = await getAllActivity();
    const list = $('activity-list');

    if (activities.length === 0) {
        list.innerHTML = `<div class="empty-state">
            <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
            <p>${t('No activity yet')}</p>
            <span>${t('Your credential activity will appear here')}</span>
        </div>`;
        return;
    }

    list.innerHTML = '';
    activities.sort((a, b) => b.timestamp - a.timestamp);
    for (const act of activities) {
        const item = document.createElement('div');
        item.className = 'activity-item';
        item.innerHTML = `
            <span class="activity-dot activity-dot--${esc(act.type)}"></span>
            <div class="activity-info">
                <strong>${esc(tr(act.action))}</strong>
                <span>${esc(act.credentialName)}${act.issuerOrVerifier ? ' — ' + esc(act.issuerOrVerifier) : ''}</span>
            </div>
            <span class="activity-time">${esc(formatTime(act.timestamp))}</span>`;
        list.appendChild(item);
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
    ];
    for (const [label, value] of metaItems) {
        if (!value) continue;
        metaHtml += `<div class="claim-row">
            <span class="claim-label">${esc(label)}</span>
            <span class="claim-value">${esc(value)}</span>
        </div>`;
    }
    metaHtml += '</div>';
    $('detail-metadata').innerHTML = metaHtml;

    showScreen('detail');
}

async function deleteCredential(credId: string): Promise<void> {
    const cred = await getCredential(credId);
    if (!cred) return;

    await removeCredential(cred, getCredentialDisplayName(cred));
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

// The same screen asks to store a credential and to share one.
function setConsentTexts(title: Msg, sub: Msg, accept: Msg): void {
    document.querySelector('#flow-consent h2')!.textContent = t(title);
    document.querySelector('#flow-consent .flow-sub')!.textContent = t(sub);
    $('btn-consent-accept').textContent = t(accept);
}

function showCredentialConsent(
    received: Received[], issuerUrl: string, issuerMeta: CredentialIssuerMetadata,
): Promise<boolean> {
    return new Promise((resolve) => {
        consentResolve = resolve;
        showFlowPhase('consent');
        setConsentTexts('Review Credential', 'The following credential has been issued. Review the details before storing it.', 'Accept & Store');

        const issuerDisplay = issuerMeta.display?.[0]?.name ?? issuerUrl;
        $('consent-issuer').innerHTML = `
            <div class="consent-issuer-info">
                <strong>${esc(issuerDisplay)}</strong>
                <span>${esc(issuerUrl)}</span>
            </div>`;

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
    showScreen('flow');
    showFlowPhase('processing');
    try {
        const issuerUrl = offer.credential_issuer;
        const grant = analyzeGrant(offer);
        plog('info', 'Issuer: ' + issuerUrl + ' | Configs: ' + offer.credential_configuration_ids.join(', ') + ' | Grant: ' + grant.type);

        updateFlowStatus('Fetching issuer metadata...');
        const issuerMeta = await fetchIssuerMetadata(issuerUrl);
        plog('ok', 'Issuer metadata OK — credential_endpoint: ' + issuerMeta.credential_endpoint);
        const configIds = supportedConfigs(issuerMeta, offer.credential_configuration_ids);
        const authServerUrl = resolveAuthServerUrl(issuerMeta, issuerUrl);
        const authMeta = await fetchAuthServerMetadata(authServerUrl);
        plog('ok', 'Auth metadata OK (' + authServerUrl + ') — token_endpoint: ' + authMeta.token_endpoint);

        if (grant.type === 'pre-authorized_code') {
            await executePreAuthFlow(offer, grant, issuerMeta, authMeta, configIds);
        } else {
            await executeAuthCodeFlow(offer, grant, issuerMeta, authMeta, configIds, authServerUrl);
        }
    } catch (err) {
        showFlowError((err as Error).message);
        await logActivity('Issuance failed', '', '', 'failed', (err as Error).message);
    }
}

async function executePreAuthFlow(
    offer: CredentialOffer, grant: GrantInfo,
    issuerMeta: CredentialIssuerMetadata, authMeta: AuthServerMetadata,
    configIds: string[],
): Promise<void> {
    updateFlowStatus('Requesting access token...');
    const tokenParams: Record<string, string> = {
        grant_type: PRE_AUTH_GRANT,
        'pre-authorized_code': getPreAuthCode(grant),
    };
    if (getPreAuthTxCode(grant)) {
        const txCode = await promptTxCode();
        if (!txCode) { showScreen('wallet'); return; }
        tokenParams.tx_code = txCode;
    }
    const tokenResponse = await requestToken(authMeta.token_endpoint, tokenParams);
    plog('ok', 'Token OK — type: ' + tokenResponse.token_type);

    await receiveCredentials(issuerMeta, offer.credential_issuer, configIds, tokenResponse, WALLET_BASE, null);
}

async function executeAuthCodeFlow(
    offer: CredentialOffer | null, grant: GrantInfo,
    issuerMeta: CredentialIssuerMetadata, authMeta: AuthServerMetadata,
    configIds: string[], authServerUrl: string,
): Promise<void> {
    const issuerUrl = offer?.credential_issuer ?? ISSUER_BASE;
    const scope = scopeOf(issuerMeta, configIds);
    const clientId = WALLET_BASE;
    const redirectUri = WALLET_BASE + '/';
    const state = generateRandomString(16);
    const isHaip = !!(authMeta.dpop_signing_alg_values_supported?.length);

    updateFlowStatus('Generating PKCE challenge...');
    const pkce = await generatePkce();

    let dpopKeyPair: CryptoKeyPair | null = null;
    let wiaKeyPair: CryptoKeyPair | null = null;
    if (isHaip) {
        updateFlowStatus('Generating cryptographic keys...');
        dpopKeyPair = await generateExtractableKeyPair();
        wiaKeyPair = await generateExtractableKeyPair();
    }

    const parEndpoint = authMeta.pushed_authorization_request_endpoint;
    let requestUri: string | null = null;

    if (parEndpoint) {
        updateFlowStatus('Sending authorization request...');
        const parParams: Record<string, string> = {
            client_id: clientId,
            redirect_uri: redirectUri,
            response_type: 'code',
            scope,
            state,
            code_challenge: pkce.code_challenge,
            code_challenge_method: 'S256',
        };
        const issuerState = (grant.data as AuthCodeGrant).issuer_state;
        if (issuerState) parParams.issuer_state = issuerState;

        let dpopProofPar: string | undefined;
        let wiaJwt: string | undefined;
        let popJwt: string | undefined;
        if (isHaip && dpopKeyPair && wiaKeyPair) {
            dpopProofPar = await buildDpopProof(dpopKeyPair, 'POST', parEndpoint);
            // Prefer a hardware-bound key derived from the passkey via PRF; the
            // same key binds the WIA (cnf) and signs the PoP. Falls back to the
            // stored wiaKeyPair where PRF is unsupported.
            const popKey = (await getPrfWiaKeyPair()) ?? wiaKeyPair;
            wiaJwt = await obtainWia(popKey, clientId);
            popJwt = await generateWiaPop(popKey, clientId, authServerUrl);
        }
        const parResponse = await pushAuthorizationRequest(parEndpoint, parParams, dpopProofPar, wiaJwt, popJwt);
        requestUri = parResponse.request_uri;
    }

    // Save flow state for callback
    const flowState: AuthFlowState = {
        offer, issuerMeta, authMeta, configIds, state,
        codeVerifier: pkce.code_verifier,
        isHaip, clientId, redirectUri, issuerUrl, authServerUrl,
    };
    if (dpopKeyPair) flowState.dpopKeyPair = await exportKeyPair(dpopKeyPair);
    if (wiaKeyPair) flowState.wiaKeyPair = await exportKeyPair(wiaKeyPair);
    sessionStorage.setItem(AUTH_FLOW_KEY, JSON.stringify(flowState));

    // Redirect to authorize
    let authorizeUrl = authMeta.authorization_endpoint ?? (issuerUrl + '/oid4vci/v1/authorize');
    if (requestUri) {
        authorizeUrl += '?request_uri=' + encodeURIComponent(requestUri) + '&client_id=' + encodeURIComponent(clientId);
    } else {
        authorizeUrl += '?response_type=code&client_id=' + encodeURIComponent(clientId)
            + '&redirect_uri=' + encodeURIComponent(redirectUri)
            + '&scope=' + encodeURIComponent(scope)
            + '&state=' + state
            + '&code_challenge=' + pkce.code_challenge
            + '&code_challenge_method=S256';
        // Issuer-initiated: forward issuer_state so the issuer resolves the
        // already-prepared issuance (its issuanceRecordId) and skips the
        // identification step — the issuer already has the subject's data.
        // Without this, the non-PAR /authorize sees no issuer_state and falls
        // back to the wallet-initiated identify redirect.
        const issuerState = (grant.data as AuthCodeGrant).issuer_state;
        if (issuerState) authorizeUrl += '&issuer_state=' + encodeURIComponent(issuerState);
    }
    // authorization_endpoint comes from the issuer's metadata, which the
    // credential offer points to: never navigate to a non-http(s) URL
    // (javascript:, data:), which would run script in the wallet's origin.
    if (!isHttpUrl(authorizeUrl)) {
        showFlowError('Invalid authorization endpoint in the issuer metadata');
        return;
    }
    window.location.href = authorizeUrl;
}

async function handleAuthCallback(params: URLSearchParams): Promise<boolean> {
    if (!params.has('code') && !params.has('error')) return false;

    window.history.replaceState({}, '', window.location.pathname);

    const flowStateJson = sessionStorage.getItem(AUTH_FLOW_KEY);
    sessionStorage.removeItem(AUTH_FLOW_KEY);
    if (!flowStateJson) { showFlowError('No flow state found for authorization callback'); return true; }

    const flowState: AuthFlowState = JSON.parse(flowStateJson);

    showScreen('flow');
    showFlowPhase('processing');

    try {
        const code = authorizationCode(params, flowState);
        const dpopKeyPair = flowState.dpopKeyPair ? await importKeyPair(flowState.dpopKeyPair) : null;
        const wiaKeyPair = flowState.wiaKeyPair ? await importKeyPair(flowState.wiaKeyPair) : null;

        updateFlowStatus('Exchanging authorization code...');
        const tokenParams: Record<string, string> = {
            grant_type: 'authorization_code',
            code,
            redirect_uri: flowState.redirectUri,
            code_verifier: flowState.codeVerifier,
        };
        const tokenOptions: { dpopProof?: string; wiaJwt?: string; popJwt?: string } = {};
        if (flowState.isHaip && dpopKeyPair && wiaKeyPair) {
            tokenOptions.dpopProof = await buildDpopProof(dpopKeyPair, 'POST', flowState.authMeta.token_endpoint);
            const popKey = (await getPrfWiaKeyPair()) ?? wiaKeyPair;
            tokenOptions.wiaJwt = await obtainWia(popKey, flowState.clientId);
            tokenOptions.popJwt = await generateWiaPop(popKey, flowState.clientId, flowState.authServerUrl);
        }
        const tokenResponse = await requestToken(flowState.authMeta.token_endpoint, tokenParams, tokenOptions);

        await receiveCredentials(
            flowState.issuerMeta, flowState.issuerUrl, flowState.configIds, tokenResponse, flowState.clientId,
            flowState.isHaip ? dpopKeyPair : null,
        );
    } catch (err) {
        showFlowError((err as Error).message);
        await logActivity('Issuance failed', flowState.configIds[0], flowState.issuerUrl, 'failed', (err as Error).message);
    }
    return true;
}

/** A credential that passed every check and waits for the person's answer. */
interface Received {
    credential: StoredCredential;
    configId: string;
    notificationId?: string;
}

// receiveCredentials asks for each credential, each with a key of its own, and
// stores them all or none, as the person says. One that is not correct does not
// stop the others.
async function receiveCredentials(
    issuerMeta: CredentialIssuerMetadata, issuerUrl: string, configIds: string[],
    token: TokenResponse, clientId: string, dpopKeyPair: CryptoKeyPair | null,
): Promise<void> {
    const received: Received[] = [];
    const failures: { configId: string; error: Error }[] = [];
    for (const configId of configIds) {
        try {
            received.push(await receiveCredential(issuerMeta, issuerUrl, configId, token, clientId, dpopKeyPair));
        } catch (err) {
            failures.push({ configId, error: err as Error });
        }
    }
    if (received.length === 0) throw failures[0].error;
    for (const { configId, error } of failures) {
        await logActivity('Issuance failed', configId, issuerUrl, 'failed', error.message);
    }

    const accepted = await showCredentialConsent(received, issuerUrl, issuerMeta);
    for (const { credential, configId, notificationId } of received) {
        if (accepted) {
            await saveCredential(credential);
            const name = credentialConfig(issuerMeta, configId).credential_metadata?.display?.[0]?.name ?? getClaimLabel(configId);
            await logActivity('Credential received', name, credential.issuerName, 'issued');
        }
        await notifyIssuer(accepted ? 'credential_accepted' : 'credential_deleted', issuerMeta, token, notificationId);
    }
    if (accepted) {
        await renderCredentials();
    }
    await renderActivity();
    showScreen('wallet');
}

async function receiveCredential(
    issuerMeta: CredentialIssuerMetadata, issuerUrl: string, configId: string,
    token: TokenResponse, clientId: string, dpopKeyPair: CryptoKeyPair | null,
): Promise<Received> {
    updateFlowStatus('Requesting nonce...');
    const nonceEndpoint = issuerMeta.nonce_endpoint!;
    const nonce = await requestNonce(nonceEndpoint, dpopKeyPair
        ? { dpopProof: await buildDpopProof(dpopKeyPair, 'POST', nonceEndpoint) } : {});

    updateFlowStatus('Generating proof...');
    const holderKey = await generateHolderKeyPair();
    const proofJwt = await buildProofJwt(holderKey, clientId, issuerUrl, nonce.c_nonce);

    updateFlowStatus('Requesting credential...');
    const response = await requestCredential(
        issuerMeta.credential_endpoint, token.access_token, token.token_type, configId, proofJwt, {
            encryption: credentialEncryption(issuerMeta),
            ...dpopKeyPair && { dpopProof: await buildDpopProof(dpopKeyPair, 'POST', issuerMeta.credential_endpoint, token.access_token) },
        },
    );

    updateFlowStatus('Checking the credential...');
    try {
        const credential = await checkedCredential(response, issuerMeta, issuerUrl, configId, holderKey);
        return { credential, configId, notificationId: response.notification_id };
    } catch (err) {
        await notifyIssuer('credential_failure', issuerMeta, token, response.notification_id);
        throw err;
    }
}

async function checkedCredential(
    response: CredentialResponse, issuerMeta: CredentialIssuerMetadata,
    issuerUrl: string, configId: string, holderKey: CryptoKeyPair,
): Promise<StoredCredential> {
    const raw = response.credentials[0].credential;
    const config = credentialConfig(issuerMeta, configId);
    const stored = {
        id: crypto.randomUUID(), rawSdJwt: raw, holderKey, issuer: issuerUrl, credentialConfigId: configId,
        issuerName: issuerMeta.display?.[0]?.name ?? issuerUrl, issuedAt: Date.now(),
    };
    let credential: StoredCredential;
    if (config.format === 'mso_mdoc') {
        const mdoc = parseMdoc(raw);
        credential = {
            ...stored, format: 'mso_mdoc', vct: mdoc.docType, claims: mdoc.claims,
            metadata: { alg: 'ES256', issuedAt: mdoc.validFrom, expiresAt: mdoc.validUntil },
        };
    } else {
        const sdJwt = parseSdJwt(raw);
        const date = (seconds?: number) => seconds ? new Date(seconds * 1000).toISOString() : null;
        credential = {
            ...stored, format: (sdJwt.header.typ as string) || 'dc+sd-jwt', vct: sdJwt.vct ?? '', claims: await sdJwtClaims(raw),
            metadata: { alg: (sdJwt.header.alg as string) || 'ES256', issuedAt: date(sdJwt.issuedAt), expiresAt: date(sdJwt.expiresAt) },
        };
    }
    checkCredentialType(config, credential.vct);
    await checkReceived(raw, config.format, await exportPublicJwk(holderKey));
    return credential;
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
        const meta = await fetchIssuerMetadata(ISSUER_BASE);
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
                startWalletInitiatedFlow(configIds, meta);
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

async function startWalletInitiatedFlow(configIds: string[], issuerMeta: CredentialIssuerMetadata): Promise<void> {
    showScreen('flow');
    showFlowPhase('processing');
    updateFlowStatus('Starting wallet-initiated issuance...');

    try {
        const authServerUrl = resolveAuthServerUrl(issuerMeta, ISSUER_BASE);
        const authMeta = await fetchAuthServerMetadata(authServerUrl);
        const grant: GrantInfo = { type: 'authorization_code', data: {} };
        await executeAuthCodeFlow(null, grant, issuerMeta, authMeta, supportedConfigs(issuerMeta, configIds), authServerUrl);
    } catch (err) {
        showFlowError((err as Error).message);
        await logActivity('Issuance failed', configIds[0], ISSUER_BASE, 'failed', (err as Error).message);
    }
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
        plog('ok', 'Authorization Request received');
        plog('ok', 'Verifier in the trusted list: ' + verifier.name + ' (' + authReq.client_id + ')');

        // 2b. The client_id in the outer authorization request parameters MUST
        // match the client_id inside the signed request object (OID4VP §5).
        // Reject the request on mismatch — do not present.
        if (clientId && clientId !== authReq.client_id) {
            showFlowError('Rejected: client_id in the request does not match the signed request object');
            return;
        }

        // 2c. redirect_uri MUST NOT be present with response_uri (OID4VP §8.2).
        // Reject the request — do not present.
        if (authReq.redirect_uri) {
            showFlowError('Rejected: redirect_uri must not be present with direct_post');
            return;
        }

        // 2d. If the request carries transaction_data, every entry's "type" must
        // be one the wallet supports (OID4VP §5). The wallet supports none, so
        // any transaction_data entry is rejected — do not present.
        if (authReq.transaction_data && authReq.transaction_data.length > 0) {
            showFlowError('Rejected: unsupported transaction_data type');
            return;
        }

        // 3. What the wallet can answer (DCQL).
        updateFlowStatus('Searching for matching credential...');
        const plan = await planWithUsable(authReq.dcql_query);
        plog('ok', 'The wallet can answer: ' + [...plan.candidates.keys()].join(', '));

        // 4. The person sees what goes, and chooses.
        const chosen = await showPresentationConsent(plan, verifier);
        if (!chosen) {
            plog('info', 'User declined presentation');
            showScreen('wallet');
            return;
        }

        // 5. Build VP Token
        showFlowPhase('processing');
        updateFlowStatus('Building VP Token...');
        const vpToken = await buildAnswer(authReq, chosen);
        plog('ok', 'VP Token built for: ' + Object.keys(vpToken).join(', '));

        // 6. Submit to verifier
        updateFlowStatus('Sending presentation to verifier...');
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
        for (const { credential } of chosen.values()) {
            await logActivity('Credential presented', getCredentialDisplayName(credential), verifier.name, 'presented');
        }
        await renderActivity();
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

    } catch (err) {
        if (err instanceof UntrustedVerifierError) {
            plog('error', err.message);
            showFlowError('The identity of who asks for your data could not be verified. The request is not trustworthy. No data was sent.');
            return;
        }
        if (err instanceof NoMatchError) {
            showFlowError(err.held
                ? 'Your credential does not have all the data asked for. No data was sent. Type:'
                : 'No matching credential found for type:', err.types.join(', '));
            return;
        }
        if (err instanceof InvalidQueryError) plog('error', 'Invalid DCQL query');
        showFlowError(err instanceof Error ? err.message : 'Presentation failed');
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

// Null when the person declines.
function showPresentationConsent(plan: Plan, verifier: Verifier): Promise<Map<string, Candidate> | null> {
    return new Promise((resolve) => {
        let chosen = new Map<string, Candidate>();
        const accept = $('btn-consent-accept') as HTMLButtonElement;
        consentResolve = accepted => {
            accept.disabled = false; // the same button stores a credential
            resolve(accepted ? chosen : null);
        };
        showFlowPhase('consent');
        setConsentTexts('Share Credential', 'The verifier will receive exactly this data.', 'Share');

        $('consent-issuer').innerHTML = `
            <div class="consent-issuer-info">
                <strong>${esc(verifier.name)}</strong>
                <span>${esc(verifier.organization)}</span>
            </div>`;

        drawPresentationConsent($('consent-claims'), plan, {
            credential: getCredentialDisplayName,
            detail: c => c.issuerName + ' · ' + formatDate(c.issuedAt),
            label: getClaimLabel,
            value: formatClaimValue,
        }, now => {
            chosen = now;
            accept.disabled = now.size === 0;
        });
    });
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
}

// =========================================================================
// Initialization
// =========================================================================

async function init(): Promise<void> {
    await openDb();
    // The wallet opens also when this clean-up fails: it tries again next time.
    await forgetIssuanceTokens().catch(err => console.warn('Clean-up failed:', err));
    applyPrivacy();

    const params = new URLSearchParams(window.location.search);

    // Handle auth code callback
    if ((params.has('code') || params.has('error')) && hasSession()) {
        const handled = await handleAuthCallback(params);
        if (handled) return;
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
