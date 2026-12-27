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

## Who can ask for data

The wallet answers only a signed request (HAIP, `x509_hash`) whose access
certificate comes from a CA of the trusted list of access certificate
providers (`src/trust.ts`). It shows the name in that certificate. If a check
fails, or the list is not available, it says that the request is not
trustworthy and sends nothing. It does not check yet whether the certificate
is revoked.

## Configuration (build time)

The hosts are fixed when the wallet is built (Vite `import.meta.env`):

| Variable | Default | Meaning |
|---|---|---|
| `VITE_ISSUER_BASE` | `https://ohvea-issuer.fikua.com` | Credential Issuer the wallet talks to when no offer names one |
| `VITE_WALLET_PROVIDER_BASE` | `https://ohvea-wallet-provider.fikua.com` | Wallet Provider that issues the WIA (`/wallet-provider/issue-wia`) |
| `VITE_ACCESS_CA_LIST_URL` | `https://ohvea-trust.fikua.com/lote/access-certificate-providers` | Trusted list (LoTE) of the CAs of access certificates. Its signer must be `src/list-signer.ts` |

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
