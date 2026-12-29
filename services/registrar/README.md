# registrar

The simulated **registrar** of Fikua Ohvea. It publishes the register of wallet-relying parties: who takes part, which services each entity has, what each service issues, and what it may ask for. It has the read API of TS5 1.6.1, with signed answers. Everything is a simulation: no entity is real.

Why it is like this: [docs/design.md](docs/design.md).

## The register

`data/register.yaml` is the source of truth, reviewed by PR. Its field names are those of TS5. The service checks the file at start and stops when it is wrong: the JSON schema of TS5, the members that must be present, unique identifiers, the entitlements of ETSI TS 119 475, and a status that agrees with its dates.

- **To change it:** open a PR. The entities of the online registration are not in this file.
- **To suspend or end a service:** set `status` and `suspendedAt` or `revokedAt`. For an intended use, set `revokedAt`.
- **Never delete** an entity, a service or an intended use. The CIR (EU) 2025/848 asks to keep the data for 10 years.

## HTTP (public, read-only)

| Route | Answer |
| --- | --- |
| `GET /wrp` | The entities that match every filter. No match is an empty list |
| `GET /wrp/{identifier}` | One entity, or 404 |
| `GET /wrp/{identifier}/services/{serviceIdentifier}` | One entity with only that service, or 404 |
| `GET /wrp/check-intended-use` | `{"isRegistered": true}` when an intended use in force matches. 404 when the `identifier` is not registered |
| `GET /wrp/{identifier}/services/{serviceIdentifier}/registration-certificate` | The registration certificate (WRPRC) of the service. With `intendedUseIdentifier`, the one of that use. 404 when it is not in force |
| `GET /status-lists/1` | The status list of the registration certificates |
| `GET /policy` | The registration policy and the certificate policy |
| `GET /jwks` | The key that signs, with its certificate |
| `GET /` | Redirects to the explorer |
| `GET /health` | `application/health+json` |

An answer is a compact JWS (ES256, `application/jwt`) with `iss`, `iat` and `data`. The header `x5c` has the certificate of the seal, and the HTTP header `x-jku-url` points to `/jwks`.

### Registration certificates

`rc-wrp+jwt` of ETSI TS 119 475 v1.2.1, signed (JAdES B-B) by the provider of registration certificates, which has its own seal. They come from the register and are not stored. Each one is valid for 30 days.

- Each certificate has its own index in the status list, and PostgreSQL keeps it. A change in the register, a suspension too, revokes at once and for ever the certificate of before. When the service is active again, its certificate has another index: the wallet or the service has to get it again.
- `service_id` and `service_name` are our names. The ARF asks for these data (RPRC_04a), and TS 119 475 has no member for them yet.

### Online registration

| Route | Who | |
| --- | --- | --- |
| `POST /applications` | anybody | asks to register an entity, or to change it. The body has the data of TS5 and `postalAddress` |
| `GET /applications/{id}` | who has the number | `pending`, `approved` or `rejected` |
| `POST /operator/applications/{id}` | operator | `{"approve": true, "reason": "…"}` |
| `POST /operator/wrp/{identifier}/services/{serviceIdentifier}/status` | operator | `{"status": "active, suspended or revoked", "reason": "…"}` |
| `GET /operator/changes` | operator | every application, decision and change |

The changes are in PostgreSQL, in order, and are never deleted.

- The data of an entity of `register.yaml` change only with a PR. The online registration is for the entities that are not in the file. If a PR adds one of them to the file, the file wins. An online entity that repeats an identifier of the file is not published, and the service writes an error.
- An entity with a change that is not used, or with a service that an operator ended and that is not in the register any more, cannot apply again, with none of its identifiers: the answer is 409. A PR that takes the conflict away, or that adds the entity to the file, solves it.
- A status that an operator sets applies to every entity, also after a new version of the file. What is revoked online does not come back. What only the file revokes comes back if a PR takes the revocation out of the file.
- An operator can activate a service that the file suspends. If a PR suspends it again with another `suspendedAt`, it is suspended.
- The registrar sets the status and the dates. Those that the applicant writes are not used, except that `revokedAt` in an intended use asks to end it.
- An application is refused with 409 when the entity changed after it.
- When the database does not answer to a change, the answer is 503, and it says whether the change can be in the log. If it can, the registrar writes it again every 10 seconds until the log has it, and then the register has it too. Meanwhile it takes no other change. A restart ends these attempts: the log of the service names the change, and the operator looks in `GET /operator/changes` and sends it again if it is not there.

An operator sends an access token of the realm, as in the issuer. Without `OPERATOR_ISSUER` these routes are closed. At most 20 applications per hour.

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
| `WRPRC_DSS_CLIENT_ID`, `WRPRC_DSS_CLIENT_SECRET`, `WRPRC_DSS_CREDENTIAL_PASSWORD` | | the seal of the provider of registration certificates |
| `WRPRC_DSS_CREDENTIAL_ID` | `sandbox-registration-certificate-provider-ohvea-001` | |
| `REGISTRAR_DB_URL` | | PostgreSQL: the changes and the indexes of the status list. Necessary, except with `REGISTRAR_DEV_SIGNER=1` |
| `OPERATOR_ISSUER`, `OPERATOR_JWKS_URL`, `OPERATOR_AUDIENCE`, `OPERATOR_GROUP` | | who may decide |
| `REGISTRAR_DEV_SIGNER` | | `1` signs with a throw-away key when Fikua Sign is not configured. Local runs only; logs a warning |

Without Fikua Sign and without `REGISTRAR_DEV_SIGNER=1` the service does not start. It does not start either when the seal is not the one of the registrar in `register.yaml` (`organizationName` and `organizationIdentifier`).

## Develop

```sh
make run     # local run on :8080 with a throw-away key
go test ./services/registrar/...
```
