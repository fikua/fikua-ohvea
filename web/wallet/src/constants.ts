// Build-time configuration (Vite): the hosts of the services the wallet
// calls. Set VITE_ISSUER_BASE / VITE_WALLET_PROVIDER_BASE when running
// `npm run build` (or `npm run dev`) to point the wallet at another
// deployment; the defaults are Fikua Ohvea's.
const fromEnv = (value: string | undefined, fallback: string): string =>
    (value || fallback).replace(/\/+$/, '');

// The Credential Issuer. Its own metadata's authorization_servers[0]
// names the Authorization Server (the issuer's own in Fikua Ohvea; see
// protocol.ts's resolveAuthServerUrl) — this constant is never assumed
// to also be the Authorization Server.
export const ISSUER_BASE = fromEnv(import.meta.env.VITE_ISSUER_BASE, 'https://ohvea-issuer.fikua.com');
// The wallet PWA is served at its own domain's root
// (https://ohvea-wallet.fikua.com), so location.origin alone is correct.
export const WALLET_BASE = location.origin;

// Wallet Provider — issues the Wallet Instance Attestation. Standalone Go
// service, signs via Fikua Sign. It also keeps the keys of the credentials.
export const WALLET_PROVIDER_BASE =
    fromEnv(import.meta.env.VITE_WALLET_PROVIDER_BASE, 'https://ohvea-wallet-provider.fikua.com') + '/wallet-provider';

// The trusted lists (LoTE) that this wallet uses, and the catalogue of
// attestations, which says the list of the providers of each type (trust.ts).
export const TRUST_BASE = fromEnv(import.meta.env.VITE_TRUST_BASE, 'https://ohvea-trust.fikua.com') + '/lote/';
export const ACCESS_CA_LIST_URL =
    fromEnv(import.meta.env.VITE_ACCESS_CA_LIST_URL, TRUST_BASE + 'access-certificate-providers');
export const REGISTRATION_CA_LIST_URL =
    fromEnv(import.meta.env.VITE_REGISTRATION_CA_LIST_URL, TRUST_BASE + 'registration-certificate-providers');
export const CATALOGUE_URL =
    fromEnv(import.meta.env.VITE_REGISTRY_BASE, 'https://ohvea-attestation-registry.fikua.com') + '/api/v1/schemes';

// The keys of the certificate transparency logs (SPKI, base64, separated by
// commas). Empty: there is no log, and the wallet does not look for its proof.
export const CT_LOG_KEYS = (import.meta.env.VITE_CT_LOG_KEYS ?? '').split(',').map((k: string) => k.trim()).filter(Boolean);

// What to do with an issuer that is not well registered. The norm refuses it
// from 2028; until then the wallet warns, and the person decides.
export const REFUSE_UNREGISTERED_ISSUERS = import.meta.env.VITE_REFUSE_UNREGISTERED_ISSUERS === '1';
// Conformance tests only: keeps credentials whose issuer is in no trusted list.
export const ACCEPT_UNLISTED_ISSUERS = import.meta.env.VITE_ACCEPT_UNLISTED_ISSUERS === '1';

/** The PID provider that this wallet works with (ARF 3.0, ISSU_23b). */
export const PID_PROVIDER = 'Sandbox PID Provider (TEST)';

/** The person has to confirm who they are after this time without use. */
export const IDLE_MS = 5 * 60 * 1000;

export const DB_NAME = 'fikua-wallet';
export const DB_VERSION = 2;
export const STORE_CREDENTIALS = 'credentials';
export const STORE_ACTIVITY = 'activity';
// Keys of the wallet towards an issuer: during an issuance, and to renew it.
export const STORE_GRANTS = 'grants';

/** This browser has a wallet: the start screen asks for its passkey. */
export const PASSKEY_KEY = 'fikua_passkey';
/** The revocation code, until the person says that they have kept it. */
export const REVOCATION_CODE_KEY = 'fikua_revocation_code';
/** The identifier of this wallet in the provider: a person can have the passkeys of two. */
export const UNIT_KEY = 'fikua_unit';
export const SESSION_KEY = 'fikua_session';
export const PRIVACY_KEY = 'fikua_privacy';
export const AUTH_FLOW_KEY = 'fikua_auth_flow';
export const PENDING_OFFER_KEY = 'fikua_pending_offer';
// An OID4VP request opened on the wallet's URL before the holder signed in.
export const PENDING_PRESENTATION_KEY = 'fikua_pending_presentation';
// The way back from an issuer, when the person has to confirm who they are first.
export const PENDING_CALLBACK_KEY = 'fikua_pending_callback';
// The credentials to ask for again, after a change of wallet.
export const RESTORE_KEY = 'fikua_restore';

export const PRE_AUTH_GRANT = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';
