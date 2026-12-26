# registrar

The simulated **registrar** of Fikua Ohvea. It publishes the register of wallet-relying parties: who takes part, which services each entity has, what each service issues, and what it may ask for. It has the read API of TS5 1.6.1, with signed answers. Everything is a simulation: no entity is real.

Why it is like this: [docs/design.md](docs/design.md).

## The register

`data/register.yaml` is the source of truth, reviewed by PR. Its field names are those of TS5. The service checks the file at start and stops when it is wrong: the JSON schema of TS5, the members that must be present, unique identifiers, the entitlements of ETSI TS 119 475, and a status that agrees with its dates.

- **To change it:** open a PR. The history of git is the record of changes.
- **To suspend or end a service:** set `status` and `suspendedAt` or `revokedAt`. For an intended use, set `revokedAt`.
- **Never delete** an entity, a service or an intended use. The CIR (EU) 2025/848 asks to keep the data for 10 years.

## HTTP (public, read-only)

| Route | Answer |
| --- | --- |
| `GET /wrp` | The entities that match every filter. No match is an empty list |
| `GET /wrp/{identifier}` | One entity, or 404 |
| `GET /wrp/{identifier}/services/{serviceIdentifier}` | One entity with only that service, or 404 |
| `GET /wrp/check-intended-use` | `{"isRegistered": true}` when an intended use in force matches. 404 when the `identifier` is not registered |
| `GET /jwks` | The key that signs, with its certificate |
| `GET /` | Redirects to the explorer |
| `GET /health` | `application/health+json` |

An answer is a compact JWS (ES256, `application/jwt`) with `iss`, `iat` and `data`. The header `x5c` has the certificate of the seal, and the HTTP header `x-jku-url` points to `/jwks`.

### Filters

`GET /wrp`: `identifier`, `serviceIdentifier`, `legalName`, `tradeName`, `policy`, `entitlement`, `providedAttestation`, `usesIntermediary`, `isIntermediary`, `intendedUseIdentifier`, `credentialFormat`, `credentialMeta`, `claimPath`, `limit` (1 to 100, default 20) and `cursor`.

`GET /wrp/check-intended-use`: `identifier`, `serviceIdentifier`, `intendedUseIdentifier`, `credentialFormat`, `credentialMeta`, `claimPath` and `policy`, at least one.

- The filters must match together: those of a credential in the same credential, those of an intended use in the same intended use, those of a service in the same service.
- An unknown, repeated or empty parameter is a 400.
- Write the `+` of `dc+sd-jwt` as `%2B`.
- `claimPath` is the name of a claim (`birthdate`) or a JSON array (`["address","country"]`).

### Limits

- `iat` is the start of the current hour. The same query gives the same bytes for that hour, unless its result changes.
- At most 60 new signatures per minute for the whole service. Over it, the answer is a 429 with `Retry-After`. An answer that is already signed does not count.

## Where TS5 leaves a choice

- **Dates.** The text of TS5 says `YYYY-MM-DD` and its JSON schema says `date-time`. We follow the schema.
- **Schema.** It declares most members of a service next to `properties`, not inside, so it does not check them. `internal/schema` puts them in their place before it validates.
- **Type of a provided attestation.** We publish the `vct` or the doctype, not the URL of the catalogue.
- **Type of the identifier.** `https://ohvea-registrar.fikua.com/identifier-type/organization-identifier` is our own: the `organizationIdentifier` of the certificates (ETSI EN 319 412-1). Our entities have no EUID.
- **Supervisory authority.** It is fictitious, so nobody writes to a real one about a simulation.

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `ADDR` | `:8080` | |
| `REGISTRAR_BASE_URL` | `https://ohvea-registrar.fikua.com` | `iss` of the answers and `registryURI` of every entity |
| `REGISTRAR_INFO_URL` | `https://ohvea-explorer.fikua.com/` | where `GET /` goes |
| `FIKUA_DSS_URL`, `FIKUA_DSS_CLIENT_ID`, `FIKUA_DSS_CLIENT_SECRET` | | Fikua Sign (CSC v2) and its OAuth2 client |
| `FIKUA_DSS_CREDENTIAL_ID` | `sandbox-registrar-ohvea-001` | |
| `FIKUA_DSS_CREDENTIAL_PASSWORD` | | |
| `REGISTRAR_DEV_SIGNER` | | `1` signs with a throw-away key when Fikua Sign is not configured. Local runs only; logs a warning |

Without Fikua Sign and without `REGISTRAR_DEV_SIGNER=1` the service does not start. It does not start either when the seal is not the one of the registrar in `register.yaml` (`organizationName` and `organizationIdentifier`).

## Develop

```sh
make run     # local run on :8080 with a throw-away key
go test ./services/registrar/...
```
