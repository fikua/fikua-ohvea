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
  wallet/                 Wallet Instance (web)
  cert/                   certificate enrolment page (mTLS)
  landing/                landing page
e2e/                      OpenID conformance suite runs                  — planned
```

## Rules

- **One Go module** (`go.mod` at the root) for every service. Every service has its own `cmd/`, `internal/`, `Dockerfile` and image.
- **No coupling between services.** A service imports only its own packages, `pkg/...` and `internal/...`; `pkg/...` never imports a service. `scripts/check-imports.sh` checks it in CI.
- **One web app, one Node project.** Each `web/*` folder has its own `package.json`.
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

## Images

On every push to `main`, CI publishes `ghcr.io/fikua/fikua-ohvea-<service>` with the tags `latest` and `sha-<short>`. Deploying is done in `fikua-platform-iac`.

## License

Apache License 2.0, see [LICENSE](LICENSE). Licensing contact: hola@fikua.com.
