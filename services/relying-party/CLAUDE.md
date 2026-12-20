# fikua-lab-idp — Project Guide

## Purpose

The Relying Party side of the Fikua Lab EUDI Wallet ecosystem: an
**OID4VP Verifier** (`/oid4vp/v1/*`) and an **OpenID Provider**
(`/oidc/v1/*`, an OpenID Connect bridge whose login method is presenting a
credential to the Verifier).

It does **not** run an OAuth 2.0 authorization server. The OID4VCI
authorization server (RFC 8414 metadata, PAR, authorize, token and the
end-user identification UI) runs in-process inside the Credential Issuer,
`services/issuer`. Do not add AS endpoints back here.

## Status

Verifier and OpenID Provider are implemented. The Verifier is only wired
when `access-key.pem` is in `FIKUA_CERTS_DIR` (its Request Objects are signed
with the key of its own access certificate, `access-cert.pem`); the OpenID Provider only when `OIDC_CLIENTS_PATH` is set and
requires the Verifier.

A credential's issuer must be in the LoTE of its type — see
`docs/issuer-trust-validation.md`, also for what is not done (LoTL/TL).

**Deployment.** Lives only in `fikua-platform-iac/projects/fikua-lab-idp/`
(compose file, pinned release, Renovate); this repo keeps no copy.

## Architecture

```text
cmd/idp/               entrypoint: wiring only, no logic
internal/config/       env var loading
internal/crypto/       local EC P-256 ID Token key, remote Request Object signing key, response-encryption keys
internal/oauth2/       OAuth2 error model used by the Verifier's endpoints
internal/session/      in-memory OID4VP verification sessions
internal/verifier/     OID4VP Verifier service (Request Objects, response handling)
internal/sdjwtverify/  SD-JWT VC presentation verification
internal/mdocverify/   mdoc (ISO 18013-5) presentation verification
internal/statuslistcheck/  token status list check
internal/trust/        trusted lists (LoTE): is the credential's issuer in the list of its type
internal/oidcserver/   OpenID Provider (zitadel/oidc) bridge to the Verifier
internal/oidcclients/  registry of OpenID Connect Relying Parties
internal/httpapi/      JSON API — /oid4vp/v1/*, /health, /openapi.yaml
```

The OpenID Provider routes are mounted directly by `cmd/idp`
(`internal/oidcserver`), not by `internal/httpapi`.

## Conventions

- `gofmt` and `go vet` clean before every commit.
- No framework beyond what the OIDC library needs — standard library
  (`net/http`) otherwise.
- ID Token key (`idp-key.pem`): one local EC PEM, no ephemeral fallback. The
  Verifier's Request Object key is the key of its access certificate
  (`access-key.pem` + `access-cert.pem`, held by this service, never by a
  signing service); don't merge the two.
- Services in this monorepo do not import each other (`scripts/check-imports.sh`);
  small shared pieces are duplicated until extracted to `pkg/`.

## Language

- Code, comments, commit messages: English.
- Communication with the user: Catalan, Spanish, or English as they prefer.
