# Fikua Ohvea — Wallet (holder)

EUDI-style Wallet PWA of Fikua Ohvea. Served at
**<https://ohvea-wallet.fikua.com>**, from the VPS like every other component
(nginx, image `ghcr.io/fikua/fikua-ohvea-wallet`).

Vite + TypeScript + `vite-plugin-pwa`. It is the OID4VCI client (against
`ohvea-issuer.fikua.com`) and the OID4VP holder. The Authorization Server is
the issuer's own: the wallet discovers it from the issuer metadata
(`authorization_servers`), and it asks `ohvea-wallet-provider.fikua.com` for
its Wallet Instance Attestation.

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
├── nginx.conf          nginx template of the image (SPA fallback, /healthz, OTel)
├── Dockerfile          build with npm, serve dist/ with nginx
├── tsconfig.json
├── vitest.config.ts
└── shared/             Vendored shared assets (error pages)
```

## Configuration (build time)

The hosts are fixed when the wallet is built (Vite `import.meta.env`):

| Variable | Default | Meaning |
|---|---|---|
| `VITE_ISSUER_BASE` | `https://ohvea-issuer.fikua.com` | Credential Issuer the wallet talks to when no offer names one |
| `VITE_WALLET_PROVIDER_BASE` | `https://ohvea-wallet-provider.fikua.com` | Wallet Provider that issues the WIA (`/wallet-provider/issue-wia`) |

## Local development

```bash
npm ci
npm run dev          # http://localhost:3004 — calls the Ohvea hosts directly (CORS-enabled)
VITE_ISSUER_BASE=http://localhost:8081 npm run dev   # against a local issuer
npm test
```

## Build and image

```bash
npm run build        # output in dist/
docker build -t fikua-ohvea-wallet .
docker build --build-arg VITE_ISSUER_BASE=https://issuer.example.org -t fikua-ohvea-wallet .
```

The image serves `dist/` with nginx as a single-page application: non-root
user, port 8080, `GET /healthz`, OpenTelemetry traces (`OTEL_*` variables, see
`nginx.conf`). The service worker is never cached; `/assets/*` is.

## Hosting

- **Production:** `fikua-platform-iac/projects/fikua-ohvea`, behind Traefik.
  CI publishes the image on every push to `main`.
- **No backend proxy:** the wallet calls the issuer and the wallet provider
  directly from the browser; both serve permissive CORS headers
  (`internal/httpapi/cors.go` of each service).

## License

Apache-2.0. See [LICENSE](../../LICENSE).
