# Fikua Ohvea

Ohvea is the Fikua lab of the European digital identity ecosystem: issuer, relying party, wallet and trust services that follow the EUDI Architecture and Reference Framework (ARF) and the OpenID4VC HAIP profile. It shows how the parts relate. It is not a certified product: every component that a real deployment would buy (an HSM, a QTSP, a national registrar) is simulated, and can be replaced by a real service.

This monorepo replaces the separate `fikua-lab-*` repositories. Each one was imported with its history.

## Layout

```text
pkg/                      reusable libraries (public API)
  cscclient/              CSC v2 client for Fikua Sign (signHash, signDoc)
internal/platform/        shared by the services: telemetry (OTLP, traced HTTP clients, business counter),
                          health (GET /health, image healthcheck), jwks (an identity provider's keys),
                          staticfiles (styles and font of a service's pages, with a version in the address),
                          oidcsession (backend of a frontend: OpenID Connect sign-in, session cookie),
                          settings (shared environment variables, Fikua Sign), httpserver (run and stop)
services/
  issuer/                 Credential Issuer (OID4VCI 1.0, SD-JWT VC, mdoc)
  relying-party/          Wallet-Relying Party: OID4VP verifier + OpenID Provider
  wallet-provider/        Wallet Provider: Wallet Instance Attestations
  attestation-registry/   Catalogue of Attestations (rulebooks, schemes, type metadata)
  trust-lists/            Scheme operator: builds, signs and publishes the Lists of Trusted Entities
  registrar/              Registrar: publishes the register of wallet-relying parties (TS5). Not deployed yet
  demo/                   backend of the demo portal: the EUDI Wallet use cases
web/
  wallet/                 Wallet Instance (web, Vite + PWA, on Cloudflare Workers)
  cert/                   certificate enrolment page (mTLS)
  landing/                landing page, ca/es/en (static, on Cloudflare Workers)
  issuer-portal/          issuer portal: issue offers, list records (static, on Cloudflare Workers)
  explorer/               read-only view: attestation catalogue, trust lists, API specs (static, on Cloudflare Workers)
  brand/                  header, footer and font that the applications share (scripts/sync-brand.sh copies them)
  demo/                   demo portal: EUDI Wallet use cases, ca/es/en (static, on Cloudflare Workers)
e2e/                      OpenID conformance suite runs                  — planned
```

## Rules

- **Frontends on Cloudflare, services on the VPS.** `web/*` is served from Cloudflare Workers (static assets); every Go service runs on the VPS (fikua-platform-iac).
- **A frontend with a sign-in has a backend (BFF) on the VPS.** The backend signs the person in with Keycloak and keeps the session in an encrypted `HttpOnly` cookie of its own host (`internal/platform/oidcsession`); the frontend calls it with `credentials: 'include'`, only from its own origin, and never sees a token. The issuer is the issuer portal's backend (`/operator/*`); `services/demo` is the demo portal's.
- **A service has no frontend app.** A user interface that stands on its own (a portal, a viewer, a wallet) is a folder in `web/` and calls the services cross-origin. A service serves only the pages that are steps of its own protocol flow (for example the identification page of the issuer's authorization server, or the login page of the OpenID Provider). It renders them on the server with `html/template`, with no JavaScript app.
- **One Go module** (`go.mod` at the root) for every service. Every service has its own `cmd/`, `internal/`, `Dockerfile` and image.
- **No coupling between services.** A service imports only its own packages, `pkg/...` and `internal/...`; `pkg/...` never imports a service. `scripts/check-imports.sh` checks it in CI.
- **One web app, one Node project.** A `web/*` folder that needs a build has its own `package.json`. `web/landing` has one with a build and no dependencies. A static site (`web/issuer-portal`, `web/explorer`, `web/demo`) has none.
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
| demo portal (`web/demo`) | `ohvea-demo.fikua.com` | `fikua-ohvea-demo` (Worker) |
| demo backend | `ohvea-demo-api.fikua.com` | `fikua-ohvea-demo` (image) |

The signing services are the platform's: Fikua Sign (`dss.fikua.com`) and the PKI (`pki.fikua.com`). The wallet reads its hosts at build time (`VITE_ISSUER_BASE`, `VITE_WALLET_PROVIDER_BASE`, see `web/wallet/README.md`). `web/cert` (`cert.fikua.com`) is deployed on its own until it moves into Fikua Sign.

## Observability

Every service follows the Fikua observability convention (fikua-docs `conv-observability.md`) through `internal/platform/telemetry`:

- **Export.** Traces, metrics and logs over OTLP/HTTP to the platform Collector, which sends them to OpenObserve. `service.name` is `fikua-ohvea-<service>`, `service.namespace` is `fikua-ohvea` (compose `OTEL_*`).
- **Traces.** Every request is a trace (not `GET /health`). Outgoing calls (Fikua Sign, the registry, status lists) and PostgreSQL queries (otelpgx: statements with placeholders, never values) are its child spans. Each trust-lists pass is a trace too.
- **Logs.** JSON lines with `trace_id` and `span_id`. Errors carry a stable `error.type` and `error.message` cut at 280 characters; a refused request is `INFO` without its message, which could echo the request.
- **Business counter** `ohvea.business.operations` (`operation`, `outcome` = `success` / `rejected` / `error`, `error.type`), and `ohvea.business.duration` for the trust-lists job:

| Service | Operations |
| --- | --- |
| issuer | `offer.create`, `identification.complete`, `identification.reject`, `token.issue`, `credential.issue`, `credential.revoke` |
| relying-party | `presentation.request`, `presentation.verify` |
| wallet-provider | `wallet_attestation.issue` |
| trust-lists | `list.check` (timed) |
| registrar | `register.read` |
| attestation-registry | none: it only serves its catalogue (exception to OBS-09) |
| demo | `pid_access.sign_in` |

Known gaps: a signature made through Fikua Sign is a trace of its own, not a child of the request (the `crypto.Signer` interface carries no context); the issuer's record store queries have no request context either.

## Images

On every push to `main`, CI publishes `ghcr.io/fikua/fikua-ohvea-<name>` (the services and `cert`) with the tags `latest` and `sha-<short>`. All of them deploy together, from the same `sha-<short>`. Deploying is done in `fikua-platform-iac`.

## License

Apache License 2.0, see [LICENSE](LICENSE). Licensing contact: hola@fikua.com.
