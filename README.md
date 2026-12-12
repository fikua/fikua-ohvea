# Fikua Ohvea

Ohvea is the Fikua lab of the European digital identity ecosystem: issuer, relying party, wallet and trust services that follow the EUDI Architecture and Reference Framework (ARF) and the OpenID4VC HAIP profile. It shows how the parts relate. It is not a certified product: every component that a real deployment would buy (an HSM, a QTSP, a national registrar) is simulated, and can be replaced by a real service.

This monorepo replaces the separate `fikua-lab-*` repositories. Each one was imported with its history.

## Layout

```text
pkg/                      reusable libraries (public API)
  cscclient/              CSC v2 client for Fikua Sign (signHash, signDoc)
internal/platform/        telemetry, health, config shared by services   — planned
services/
  issuer/                 Credential Issuer (OID4VCI 1.0, SD-JWT VC, mdoc)
  relying-party/          Wallet-Relying Party: OID4VP verifier + OpenID Provider
  wallet-provider/        Wallet Provider: Wallet Instance Attestations
  attestation-registry/   Catalogue of Attestations (rulebooks, schemes, type metadata)
  trust-lists/            Scheme operator: builds, signs and publishes the Lists of Trusted Entities
web/
  wallet/                 Wallet Instance (web, Vite + PWA, on Cloudflare Workers)
  cert/                   certificate enrolment page (mTLS)
  landing/                landing page (static, on Cloudflare Workers)
  issuer-portal/          issuer portal: issue offers, list records (static, on Cloudflare Workers)
  explorer/               read-only view: attestation catalogue, trust lists, API specs (static, on Cloudflare Workers)
e2e/                      OpenID conformance suite runs                  — planned
```

## Rules

- **Frontends on Cloudflare, services on the VPS.** `web/*` is served from Cloudflare Workers (static assets); every Go service runs on the VPS (fikua-platform-iac).
- **A service has no frontend app.** A user interface that stands on its own (a portal, a viewer, a wallet) is a folder in `web/` and calls the services cross-origin. A service serves only the pages that are steps of its own protocol flow (for example the identification page of the issuer's authorization server, or the login page of the OpenID Provider). It renders them on the server with `html/template`, with no JavaScript app.
- **One Go module** (`go.mod` at the root) for every service. Every service has its own `cmd/`, `internal/`, `Dockerfile` and image.
- **No coupling between services.** A service imports only its own packages, `pkg/...` and `internal/...`; `pkg/...` never imports a service. `scripts/check-imports.sh` checks it in CI.
- **One web app, one Node project.** A `web/*` folder that needs a build has its own `package.json`. A static site (`web/landing`, `web/issuer-portal`, `web/explorer`) has none.
- Not multi-tenant. All the components deploy together.

## Development

```sh
pre-commit install        # blocks commits that contain secrets (gitleaks)
go build ./...
go test ./...
./scripts/check-imports.sh
```

Each service keeps its own README with its configuration. The Go Dockerfiles build from the repository root:

```sh
docker build -f services/issuer/Dockerfile .
```

## Hosts

Every component has a prefixed sub-domain of `fikua.com` and its own image. The defaults of the services and of the wallet already point at them:

| Component | Host | Image or Worker |
|---|---|---|
| landing (`web/landing`) | `ohvea.fikua.com` | `fikua-ohvea-landing` |
| issuer (with its authorization server) | `ohvea-issuer.fikua.com` | `fikua-ohvea-issuer` |
| relying party (OID4VP verifier + OpenID Provider) | `ohvea-relying-party.fikua.com` | `fikua-ohvea-relying-party` |
| wallet provider | `ohvea-wallet-provider.fikua.com` | `fikua-ohvea-wallet-provider` |
| attestation registry | `ohvea-attestation-registry.fikua.com` | `fikua-ohvea-attestation-registry` |
| trust lists | `ohvea-trust.fikua.com` | `fikua-ohvea-trust-lists` |
| wallet (`web/wallet`) | `ohvea-wallet.fikua.com` | `fikua-ohvea-wallet` |
| issuer portal (`web/issuer-portal`) | `ohvea-issuer-portal.fikua.com` | `fikua-ohvea-issuer-portal` |
| explorer (`web/explorer`) | `ohvea-explorer.fikua.com` | `fikua-ohvea-explorer` |

The signing services are the platform's: Fikua Sign (`dss.fikua.com`) and the PKI (`pki.fikua.com`). The wallet reads its hosts at build time (`VITE_ISSUER_BASE`, `VITE_WALLET_PROVIDER_BASE`, see `web/wallet/README.md`). `web/cert` (`cert.fikua.com`) is deployed on its own until it moves into Fikua Sign.

## Images

On every push to `main`, CI publishes `ghcr.io/fikua/fikua-ohvea-<name>` (the services and `cert`) with the tags `latest` and `sha-<short>`. All of them deploy together, from the same `sha-<short>`. Deploying is done in `fikua-platform-iac`.

## License

Apache License 2.0, see [LICENSE](LICENSE). Licensing contact: hola@fikua.com.
