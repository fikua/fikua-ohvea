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
// service, signs via Fikua Sign. The wallet requests a WP-signed WIA here;
// falls back to self-signed if offline.
export const WALLET_PROVIDER_BASE =
    fromEnv(import.meta.env.VITE_WALLET_PROVIDER_BASE, 'https://ohvea-wallet-provider.fikua.com') + '/wallet-provider';

// The trusted list (LoTE) of access certificate providers: the CAs whose
// relying parties may ask this wallet for data (trust.ts).
export const ACCESS_CA_LIST_URL =
    fromEnv(import.meta.env.VITE_ACCESS_CA_LIST_URL, 'https://ohvea-trust.fikua.com/lote/access-certificate-providers');

export const DB_NAME = 'fikua-wallet';
export const DB_VERSION = 1;
export const STORE_CREDENTIALS = 'credentials';
export const STORE_ACTIVITY = 'activity';

export const PASSKEY_KEY = 'fikua_passkey';
export const SESSION_KEY = 'fikua_session';
export const USER_KEY = 'fikua_user';
export const PRIVACY_KEY = 'fikua_privacy';
export const AUTH_FLOW_KEY = 'fikua_auth_flow';
export const PENDING_OFFER_KEY = 'fikua_pending_offer';
// An OID4VP request opened on the wallet's URL before the holder signed in.
export const PENDING_PRESENTATION_KEY = 'fikua_pending_presentation';
// Per-wallet salt for the WebAuthn PRF extension (WIA key derivation).
export const PRF_SALT_KEY = 'fikua_prf_salt';

export const PRE_AUTH_GRANT = 'urn:ietf:params:oauth:grant-type:pre-authorized_code';
