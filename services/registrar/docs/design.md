# Registrar: design

Status: approved on 2026-12-23. Issue: #122. Steps 1 and 2 are built; the service is not deployed.

The registrar says who takes part in Ohvea, which services each entity has, what each service may issue, and what it may ask for. Everything in it is a simulation.

## Who uses it

| Reader | What for | Issue |
| --- | --- | --- |
| Whoever issues an access certificate | Check that the entity and the service are active, and copy their names and identifiers | #127, #55 |
| Whoever issues a registration certificate | Take the entitlements, the intended uses and the provided attestations | #56 |
| The verifier | Ask only for the data of a registered intended use | #116 |
| Anyone | Read the register in the explorer | #122 |

The wallet does not need it at run time: it reads the registration certificate. It may ask the registrar when there is no certificate (#108).

## Decisions

### 1. A new service, `services/registrar`

In the Ohvea monorepo, at `ohvea-registrar.fikua.com`. The tool `pki/registration` of fikua-platform-iac stays as it is: EUDIStack uses it, and it has another data format (the payload of ETSI TS 119 475).

Not chosen: more routes in `trust-lists`. The scheme operator signs the lists and a Member State keeps the register. They are different roles with different keys.

### 2. The source is a file, reviewed by PR

`data/register.yaml`, embedded in the binary, like the lists of `trust-lists`. The service checks it at start and stops when it is wrong.

- **Changes:** a pull request. The history of git is the record of changes.
- **Suspension and end:** `status` with its date. An entity or an intended use is never deleted from the file, because the CIR asks to keep the data for 10 years.
- **No database.** The data is small and has one writer. A database comes with an online registration, if we build one. The CIR asks for online registration (Reg_07), so that row of the matrix stays "Falta".

### 3. The API is the read part of TS5 1.6.1

| Route | Answer |
| --- | --- |
| `GET /wrp` | The entities that match every filter, with `limit` and `cursor` |
| `GET /wrp/{identifier}` | One entity, or 404 |
| `GET /wrp/{identifier}/services/{serviceIdentifier}` | One entity with only that service, or 404 |
| `GET /wrp/check-intended-use` | Whether an intended use in force, of an active service, covers the query |
| `GET /jwks` | The key that signs, for the header `x-jku-url` |
| `GET /health` | As in the other services |

- Public, with CORS, and only `GET`. The write API of TS5 is informative and is not built.
- An unknown filter is a 400. If it were ignored, the answer would look like a full match.
- `postalAddress` is left out of the answers (TS5 §3.1.1).
- The explorer shows the register to people (Reg_04). It reads this API.

### 4. Every answer is signed by a fictitious registrar

A new entity, "Sandbox Registrar (TEST)", `NTRES-SANDBOXREG`, with its seal in Fikua Sign. The answers are compact JWS, ES256, `application/jwt`, with `iss`, `iat` and `data`, and `x5c` in the header.

Fikua Sign signs the hash (`signHash`) and the service builds the JWS. With `signDoc` the header would have the critical member `sigT` of JAdES, and a common JWS library refuses a critical member that it does not know.

A public API must not turn every request into a request to Fikua Sign. So:

- `iat` is the start of the current hour. The same query gives the same bytes for that hour.
- The signed answers are kept in memory, by the hash of the payload. The memory has a limit.
- New signatures have a rate limit. Over it, the answer is 429.
- The Traefik limit of the other public services applies too.

Not chosen: a key inside the service. It would avoid the calls, but every other seal of Ohvea is in Fikua Sign.

## The first data

| Entity | Identifier | Service | Entitlement |
| --- | --- | --- | --- |
| Sandbox PID Provider (TEST) | `NTRES-SANDBOXPID` | `pid-issuer` | `PID_Provider` |
| Sandbox PuB-EAA Provider (TEST) | `NTRES-SANDBOXPUBEAA` | `padro-issuer` | `PUB_EAA_Provider` |
| Sandbox Relying Party (TEST) | `NTRES-SANDBOXRP` | `demo-portal` | `Service_Provider` |

- The entity names and identifiers are those of the certificates. A test compares them with `trust-lists/data/lists.yaml`.
- `demo-portal` has one intended use: sign in with the PID, with `given_name`, `family_name` and `birthdate`.
- The identifier of a service is short and stable. It goes later into the access certificate (#127) and the registration certificate (#56), and must be the same in both.

## What it does not solve

- The verifier is one relying party for several clients. Whether it is an intermediary is #116.
- No one checks who registers. The written policy says so.
- The `Identifier.type` for `NTRES-…` is not one of the types of TS2. The policy publishes our own type, as TS5 §2.4.3.1 asks when there is no EUID.

## Steps

1. Model, file and checks, validated against the TS5 JSON schema.
2. API, signature and memory of answers.
3. Seal and client in Fikua Sign, DNS, deploy.
4. Page in the explorer, and the policy.
5. Matrix and module pages in fikua-docs.
