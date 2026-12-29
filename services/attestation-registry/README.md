# fikua-lab-attestation-registry

Catalogue of Attestations for the Fikua Lab EUDI Wallet ecosystem, per
[ARF 3.0](https://github.com/eu-digital-identity-wallet/eudi-doc-architecture-and-reference-framework)
and [ETSI TS 119 472](https://www.etsi.org/deliver/etsi_ts/119400_119499/).

Standalone Go service (no dependency on `fikua-lab`'s Java backend) that:

- serves the machine-readable Catalogue of Attestations as a JSON API, consumed by
  [`fikua-lab-issuer`](https://github.com/fikua/fikua-lab-issuer) and
  [`fikua-lab-verifier`](https://github.com/fikua/fikua-lab-verifier)
- serves a human-readable Attestation Rulebook browser, since a Rulebook is meant for people
- serves a Swagger UI for the JSON API

Currently defines: EUDI PID (one attestation type, SD-JWT VC and mdoc
formats) and a non-qualified EAA prototype for the Barcelona municipal
padró (SD-JWT VC). See [Compliance](#compliance) below for how these map
to the normative sources.

## Run

```sh
make run          # http://localhost:8080
```

## API

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/v1/schemes` | List all attestation definitions |
| GET | `/api/v1/schemes/{id}` | One definition, by scheme id (this registry's own format) |
| GET | `/api/v1/schemes/{id}/{version}` | One version of a definition. Older versions stay at their address |
| GET | `/api/v1/schemes/{id}/{version}/type-metadata` | SD-JWT VC Type Metadata Document (404 if it has no `dc+sd-jwt` format) |
| GET | `/api/v1/schemes/{id}/{version}/doctype` | mdoc document type: doctype, namespaces, data elements (404 if it has no `mso_mdoc` format) |
| GET | `/api/v1/schemas` | Catalogue API of TS11 §5: filters, pages (`limit`, `offset`), signed answer |
| GET | `/api/v1/schemas/{uuid}` | One `SchemaMeta`, signed |
| GET | `/jwks` | Key that signs the catalogue API |
| GET | `/health` | Health check |
| GET | `/openapi.yaml` | OpenAPI spec |

Every response allows any origin (CORS): the catalogue is public and read-only.

`/api/v1/schemes/{id}` returns this registry's own internal representation
(`AttestationRulebook` + `AttestationScheme`), useful for browsing and for
the Ohvea explorer. It is **not** a standards-defined credential schema
format. `/api/v1/schemes/{id}/type-metadata` is: it's a real [SD-JWT VC
Type Metadata Document](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-latest.html#name-sd-jwt-vc-type-metadata),
suitable for a Wallet or Verifier to fetch via the spec's "Registry"
retrieval method — this service acts as that registry for any `vct` it
defines.

To change a definition: copy the current file to
`data/attestations/previous/<name>-<version>.json`, then change the current one
with a new `scheme.version` (SemVer). Then write its schema documents with
`go test ./internal/catalogue -publish` and commit them.

`data/attestations/published/` has the schema documents of every version, as
they are served. A published file never changes: its hash is in the catalogue
and in issued credentials. `published_test.go` has the hash of each one: add
that of a new document. The tests refuse a current definition that changed
without a new version. The files in `previous/` are the record of the older
ones, and nothing is made from them again.

## UI

The service has no pages. The Ohvea explorer (`web/explorer`,
`ohvea-explorer.fikua.com`) lists the rulebooks and shows each one in full,
from `/api/v1/schemes`. It also shows this API's OpenAPI spec.

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `ADDR` | `:8080` | |
| `FIKUA_BASE_URL` | `https://ohvea-attestation-registry.fikua.com` | public address of the service; every `schemaURIs` entry starts with it |
| `FIKUA_DSS_URL`, `FIKUA_DSS_CLIENT_ID`, `FIKUA_DSS_CLIENT_SECRET`, `FIKUA_DSS_CREDENTIAL_ID`, `FIKUA_DSS_CREDENTIAL_PASSWORD` | | seal of the signed API, in Fikua Sign. Without `FIKUA_DSS_URL`, `/api/v1/schemas` does not exist |
| `REGISTRY_DEV_SIGNER` | | `1`: signs with a throw-away key, only in a local run |

## Sandbox trust

The PID has the attributes of the official PID Rulebook, but its trust anchor (`trustedAuthorities`) and its status list (`revocationListUrl`) are those of Ohvea. `attestationLoS` stays `iso_18045_high`: it is the level that the PID type asks for, not a claim that the Ohvea wallet meets it.

## Build

```sh
make build        # bin/registry, static binary, no CGO
```

Docker image is built `FROM scratch` — no runtime dependencies, single static binary.

## Deployment

CI (`.github/workflows/ci.yml`, shared workflows from `fikua/fikua-platform-ci-workflows`):
vet/build/test on every push and PR; on every push to `main` the image
`ghcr.io/fikua/fikua-lab-attestation-registry` is published as `latest` and `sha-<short>`, and
`gh release create vX.Y.Z` publishes it as `X.Y.Z`.

This repository does not deploy. Production is
`fikua-platform-iac/projects/fikua-lab-attestation-registry/compose.yaml`, which pins a release
(`X.Y.Z`); Renovate there opens a pull request for each new release and
merging it deploys (fikua-docs ADR 0019). No VPS or Cloudflare Access secret
is needed here.

Public at `https://ohvea-attestation-registry.fikua.com` — a plain
Cloudflare-proxied A record straight to Traefik, same pattern as `niu` and
`exam-room`. No Cloudflare Access, no Tunnel, no Worker in front (see
`fikua-platform-iac/projects/fikua-lab-attestation-registry/README.md` for
why this deliberately differs from `fikua-lab`'s own
`lab.fikua.com/<role>/` Workers pattern).


## Compliance

[docs/compliance/arf-3.0-etsi-119472-compliance.md](docs/compliance/arf-3.0-etsi-119472-compliance.md)
tracks, requirement by requirement, how the bundled attestation
definitions and domain model map to ARF 3.0, the PID Rulebook, the
Attestation Rulebook template, TS11, ETSI TS 119 472-1, and CIR
2024/2977 — including the gaps and deliberate deviations that remain
(mdoc DocType documents, CDDL-level value constraints, the catalogue-id
vs. lookup-id distinction). Read it before assuming any definition here
is production-ready or before adding a new one — the same requirements
apply.

## Claim fields for programs

Besides the Rulebook fields (`dataType` in prose, `presence`,
`disclosability`, `enum`), every claim has fields that issuers and forms read:

| Field | Meaning |
| --- | --- |
| `valueType` | `string`, `date`, `integer`, `country`, `countries`, `place` or `image`. The same in every format of a scheme. |
| `source` | Absent: the subject supplies the value. `issuer`: the issuer sets it (metadata such as `issuing_authority` or `issuance_date`) and never asks for it. |
| `value` | Fixed value of an issuer claim (for example `attestation_legal_category`). |
| `optOut` | A mandatory claim the subject may decline; the issuer then sets it empty (CIR 2024/2977, portrait). |

`TestAllBundledDefinitionsAreConformant` checks them.
