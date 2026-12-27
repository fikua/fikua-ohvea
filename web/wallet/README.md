# Fikua Ohvea — Wallet (holder)

EUDI-style Wallet PWA of Fikua Ohvea. Served at
**<https://ohvea-wallet.fikua.com>** from Cloudflare Workers (static assets
only, no Worker code).

Vite + TypeScript + `vite-plugin-pwa`. It is the OID4VCI client (against
`ohvea-issuer.fikua.com`) and the OID4VP holder. The Authorization Server is
the issuer's own: the wallet discovers it from the issuer metadata
(`authorization_servers`), and it asks `ohvea-wallet-provider.fikua.com` for
its Wallet Instance Attestation.

The wallet is in Catalan, Spanish and English. The language is the one of the
link (`?lang=ca`), else the saved one, else the browser's, else English.
The texts are in `src/i18n.ts`. Protocol logs stay in English.

## Stack

- TypeScript + Vite
- `vite-plugin-pwa` (service worker + manifest)
- Vitest (with `jsdom` + `fake-indexeddb`)

## What lives here

```text
.
├── src/                TypeScript source
├── public/             Static assets copied into dist/ verbatim
├── index.html          Vite entry
├── package.json        Scripts: dev / build / preview / test
├── vite.config.ts      Build config + PWA
├── wrangler.toml       Cloudflare Workers configuration (custom domain, SPA fallback)
├── tsconfig.json
├── vitest.config.ts
└── shared/             Vendored shared assets (error pages)
```

## Opening a request by link

A web app cannot receive the `openid4vp://`, `eu-eaa-offer://` or
`openid-credential-offer://` schemes (its QR scanner reads them all). A verifier or issuer links to the wallet's own URL with the same
query instead:

- `https://ohvea-wallet.fikua.com/?client_id=…&request_uri=…`: an OID4VP
  presentation request (the relying party's login page links to it).
- `https://ohvea-wallet.fikua.com/?credential_offer_uri=…`: a credential offer.

If the holder has not signed in yet, the wallet keeps the request and opens
it after the sign-in.

## The account and the keys

The person activates the wallet with a passkey, which opens an account at the
wallet provider (`src/provider.ts`). The provider keeps the keys of the
credentials. The person confirms each signature with the passkey, and the
provider gets only digests. The provider can revoke the wallet; the person can
do it from another device with the code that they get once. The wallet locks
after five minutes without use.

## Who can ask for data, and who can issue

| Check | If it fails |
|---|---|
| Access certificate of the verifier: signature, trusted list, not revoked | the wallet sends nothing |
| Same certificate: revocation unknown, or no proof of a transparency log | warning |
| Registration certificate (`src/registration.ts`): correct, of this service, covers the data asked for | warning |
| Policy of the issuer about who may see its credential (`src/disclosure.ts`) | warning |
| Access and registration certificates of the issuer, and whether it may issue this credential | warning before the wallet asks for it |
| Signature, type, key and dates of the credential received (`src/received.ts`) | it is not stored |
| Signer of the credential in the trusted list of its type, from the attestation catalogue | it is not stored |

After a warning the person has to tick that they understand the risk.
Qualified lists (ETSI TS 119 612) cannot be read in a browser: the wallet warns.

## Copies

The wallet asks for several copies of each credential, up to ten, each with its
own key (`src/issuing.ts`). A copy that somebody saw is deleted, and the last
one stays. When few are left, the wallet asks for more without the person. It
tells the person when the data changed.

## Activity and change of wallet

`src/history.ts` writes each operation with the data model of EC TS10, without
values. From there the person asks a service to delete their data (TS7) or
reports it (TS8). The activity and the list of credentials go out in a file
encrypted with a password (`src/backup.ts`); another wallet asks for each
credential again.

## Configuration (build time)

The hosts are fixed when the wallet is built (Vite `import.meta.env`):

| Variable | Default | Meaning |
|---|---|---|
| `VITE_ISSUER_BASE` | `https://ohvea-issuer.fikua.com` | Credential Issuer the wallet talks to when no offer names one |
| `VITE_WALLET_PROVIDER_BASE` | `https://ohvea-wallet-provider.fikua.com` | Wallet Provider: account, keys and attestations |
| `VITE_ACCESS_CA_LIST_URL` | `https://ohvea-trust.fikua.com/lote/access-certificate-providers` | Trusted list (LoTE) of the CAs of access certificates. Its signer must be `src/list-signer.ts` |
| `VITE_TRUST_BASE` | `https://ohvea-trust.fikua.com` | Trusted lists |
| `VITE_REGISTRATION_CA_LIST_URL` | `…/lote/registration-certificate-providers` | Trusted list of the signers of registration certificates |
| `VITE_REGISTRY_BASE` | `https://ohvea-attestation-registry.fikua.com` | Attestation catalogue: the trusted list of each type |
| `VITE_CT_LOG_KEYS` | *(empty)* | Keys of the transparency logs (SPKI, base64, separated by commas). Empty: the wallet does not look for the proof |
| `VITE_REFUSE_UNREGISTERED_ISSUERS` | *(empty)* | `1` refuses an issuer with a warning, instead of asking the person |
| `VITE_ACCEPT_UNLISTED_ISSUERS` | *(empty)* | `1` only for conformance tests: keeps credentials of issuers in no list |

## Local development

```bash
npm ci
npm run dev          # http://localhost:3004 — calls the Ohvea hosts directly (CORS-enabled)
VITE_ISSUER_BASE=http://localhost:8081 npm run dev   # against a local issuer
npm test
```

## Build

```bash
npm run build        # output in dist/
VITE_ISSUER_BASE=https://issuer.example.org npm run build
```

## Hosting

- **Production:** Cloudflare Workers, project `fikua-ohvea-wallet`, deployed by
  the job `deploy-wallet` of the monorepo's CI on every push to `main`, after
  the wallet's tests (shared workflow `worker-deploy.yml`: `npm ci && npm run
  build`, then `wrangler deploy`). `dist/` is served from Cloudflare's edge as a
  single-page application. Every frontend is served from Cloudflare and every
  backend from the VPS (fikua-docs ADR 0008 and ADR 0019, frontend exception).
- **Security headers:** `public/_headers`, applied by Cloudflare. The
  Content-Security-Policy only runs scripts of the wallet's own origin; a new
  third-party script, font or image host must be added there.
- **No backend proxy:** the wallet calls the issuer and the wallet provider
  directly from the browser; both serve permissive CORS headers
  (`internal/httpapi/cors.go` of each service).

## License

Apache-2.0. See [LICENSE](../../LICENSE).
