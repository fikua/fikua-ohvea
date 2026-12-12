# fikua-lab-issuer — Project Guide

## Purpose

OID4VCI credential issuer for the Fikua Lab EUDI Wallet ecosystem. This is
a Go rewrite of `fikua-lab`'s Java/Javalin `fikua-issuer` module
(`suite/backend/fikua-issuer`), merging its UI and backend into a single
deployable Go binary — the same shape as
[`fikua-lab-attestation-registry`](https://github.com/fikua/fikua-lab-attestation-registry).

**Why a rewrite and not a merge:** the Java module lives in a
Java/Gradle/Javalin monorepo; there is no Go code to fuse it with. The
previous `fikua-lab-issuer` repo was a Cloudflare-Worker-only static
frontend with zero backend of its own — see git history on `main` prior
to this rewrite.

**Independence from `fikua-lab-attestation-registry`:** this service
fetches credential-scheme definitions (claims, display metadata,
vct/docType, supported formats) from that registry's `/api/v1/schemes`
API at runtime, rather than hardcoding them (as the Java service does
today in `IssuanceService.buildCredentialConfigurations()`). No shared
Go module, no shared code — only the JSON API contract, to keep the two
services independently deployable.

**Student ID is not carried over.** The Java service also issues a
Student ID credential (EWC ds010); this rewrite drops it — PID
(SD-JWT VC + mdoc) only.

**HAIP-only, no profile system.** The Java service supports multiple
protocol profiles (a "plain" pre-authorized_code flow and a HAIP
authorization_code flow, selected via a Postgres-backed `ProfileConfig`).
This rewrite implements HAIP only: authorization_code via PAR, DPoP,
ATCA client attestation, and PKCE S256 are always mandatory. There is no
profile selection, no pre-authorized_code grant, and no
`internal/profile` package — this was a deliberate simplification, not an
oversight.

**The issuer is its own authorization server.** RFC 8414 metadata, PAR,
`/authorize`, `/token` and the end-user identification flow behind
`/authorize` run in-process (`internal/authserver`, handlers in
`internal/httpapi/authserver_handlers.go`, identification page rendered on the server from `web/templates/identify.html`, in `internal/httpapi/identify.go`).
`authorization_servers` is therefore omitted from the Credential Issuer
Metadata (OID4VCI 1.0 §12.2.4). The relying party (`services/relying-party`)
keeps only the OID4VP Verifier and the OpenID Provider; do not move AS
endpoints back there.

The AS reaches issuance records only through the `authserver.IssuanceRecords`
port, implemented by `issuance.AuthServerRecords`. Access tokens are RFC
9068 JWTs signed with a dedicated local key (`as-key.pem`, never the
DSS-held credential key) and verified in-process by `internal/accesstoken`
against that key and the AS's revocation denylist.

## Status

Full OID4VCI/HAIP flow parity is implemented and verified end-to-end
against a simulated wallet (PAR → authorize → token → nonce → credential,
for both PID sd-jwt and mdoc). Issuance records persist to Postgres when
`FIKUA_DB_URL` is set (falls back to an in-memory store otherwise — fine
for local dev, not for a real deployment). Signing can be local (PEM,
`internal/crypto.LoadFromPEM` — no ephemeral fallback, the issuer refuses
to start rather than sign with a throwaway CA nobody trusts) or remote via
a Fikua Digital Signature Service CSC v2.0 instance (`internal/cscclient`,
when `FIKUA_DSS_URL` is set — the default for every real deployment).
What remains before a production cutover:
pointing the real `ohvea-issuer.fikua.com` hostname/DNS at this service instead
of the Java issuer.

## Architecture

```text
cmd/issuer/                entrypoint: wiring only, no logic
internal/config/           env var loading
internal/registryclient/   HTTP client for fikua-lab-attestation-registry + cache/refresh
internal/credentialconfig/ AttestationScheme -> OID4VCI credential_configurations_supported
internal/oid4vci/          metadata, offer, request/response, proof validator
internal/oauth2/           error model, DPoP proof validation, ATCA client attestation, PKCE, RFC 9068 token minting
internal/authserver/       the in-process OAuth 2.0 AS: PAR, authorize, identification, token; in-memory state; IssuanceRecords port
internal/accesstoken/      verifies the AS's RFC 9068 JWT access tokens in-process (AS public key + revocation denylist)
internal/crypto/           signing key abstraction (local EC P-256/ES256 or remote crypto.Signer), JWK, PEM loaders (credential key, AS key), Wallet Provider anchor
internal/cscclient/        Fikua DSS (CSC v2.0) client — remote signing backend for internal/crypto
internal/sdjwt/            SD-JWT builder
internal/mdoc/             mdoc builder (ISO 18013-5, CBOR)
internal/issuance/         OID4VCI issuance: nonce, credential, issuance listing/revocation; Postgres or in-memory record store
internal/session/          in-memory nonce + credential-offer store
internal/httpapi/          JSON API — /oid4vci/v1/* (issuer and AS), /identify/*, well-known endpoints
web/templates/             html/templates of the identification page and the authorization error page (no JavaScript), embedded
web/static/                its CSS and favicon, served at /static/
db/                        embedded Postgres schema (schema.sql), applied idempotently at boot — no external migration tool
```

## Conventions

- `gofmt` and `go vet` clean before every commit.
- No framework — standard library only (`net/http`, `embed`), matching
  `fikua-lab-attestation-registry`'s stance. Keep it that way unless a
  real need appears.
- Services in this monorepo do not import each other
  (`scripts/check-imports.sh`); small shared pieces are duplicated until
  extracted to `pkg/`.
- Do not duplicate credential/claims definitions locally — fetch from
  `fikua-lab-attestation-registry`. If a scheme is missing there, add it
  to that registry first; don't add a local fallback table (this was
  weighed and rejected during planning — it recreates the exact
  hardcoding problem the registry exists to solve).

## Language

- Code, comments, commit messages: English.
- Communication with the user: Catalan, Spanish, or English as they prefer.

## Deployment

CI (`.github/workflows/ci.yml`, shared workflows from `fikua/fikua-platform-ci-workflows`):
vet/build/test on every push and PR; on every push to `main` the image
`ghcr.io/fikua/fikua-lab-issuer` is published as `latest` and `sha-<short>`, and
`gh release create vX.Y.Z` publishes it as `X.Y.Z`.

This repository does not deploy. Production is
`fikua-platform-iac/projects/fikua-lab-issuer/compose.yaml`, which pins a release
(`X.Y.Z`); Renovate there opens a pull request for each new release and
merging it deploys (fikua-docs ADR 0019). No VPS or Cloudflare Access secret
is needed here.

Public at `ohvea-issuer.fikua.com` — a plain Cloudflare-proxied A record
straight to Traefik, same pattern as `fikua-lab-attestation-registry`.
No Tunnel, no Cloudflare Access, no Worker in front.

