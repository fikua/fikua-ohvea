# fikua-lab-issuer

OID4VCI credential issuer for the Fikua Lab EUDI Wallet ecosystem.

Standalone Go service (single binary, no dependency on `fikua-lab`'s Java
backend) that serves both the JSON/OID4VCI API and the issuance UI — same
shape as [`fikua-lab-attestation-registry`](https://github.com/fikua/fikua-lab-attestation-registry),
from which it fetches credential-scheme definitions (claims, display
metadata, format info) over HTTP instead of hardcoding them.

This is a rewrite of `fikua-lab`'s Java/Javalin `fikua-issuer` module
(`suite/backend/fikua-issuer`). Currently issues EUDI PID (SD-JWT VC +
mdoc); Student ID is not carried over from the Java service.

**HAIP-only**: this issuer implements a single protocol profile —
authorization_code via Pushed Authorization Requests (RFC 9126), DPoP
sender-constraining (RFC 9449), ATCA draft-07 client attestation, and
PKCE S256 are all mandatory on every request. There is no profile
selection and no pre-authorized_code/plain flow.

**The issuer is its own authorization server.** The OAuth 2.0
authorization server (RFC 8414 metadata, PAR, `/authorize`, `/token`, and
the end-user identification step behind `/authorize`) runs in this same
process (`internal/authserver`). Because of that the Credential Issuer
Metadata omits `authorization_servers`, which OID4VCI 1.0 §12.2.4 defines
as "the Credential Issuer is also the Authorization Server": wallets fetch
`/.well-known/oauth-authorization-server` from this host.

Access tokens are **RFC 9068 JWTs** (`typ: at+jwt`, `iss` = `aud` = this
issuer's base URL), signed with a local EC P-256 key (`as-key.pem`) and
DPoP-bound via `cnf.jkt`. The credential endpoint verifies them in-process
against that key and the AS's revocation denylist (a reused authorization
code revokes the token minted from it) — no JWKS fetch, no polling. Tokens
last 5 minutes. Beyond the registered claims they carry `issuance_record_id`
(the record the credential is built from), `c_nonce` (accepted as the
wallet's first proof-JWT nonce) and `client_id`.

What the issuer decides on identification, reuse, dates and revocation is in
[docs/policies.md](docs/policies.md).

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ADDR` | `:8080` | listen address |
| `FIKUA_BASE_URL` | `https://ohvea-issuer.fikua.com` | Credential Issuer identifier **and** authorization server identifier (`iss`/`aud` of access tokens) |
| `FIKUA_CERTS_DIR` | `./certs` | `as-key.pem` (required: access-token key, EC P-256), `issuer-cert.pem` + `issuer-key.pem` (credential signing key when `FIKUA_DSS_URL` is unset) |
| `FIKUA_CERTS_DIR`/`access-key.pem`, `access-cert.pem` | *(absent)* | the access certificate (WRPAC) of the issuer: it signs the metadata for a wallet that asks for `application/jwt`. Its DNS SAN must be the host of `FIKUA_BASE_URL` |
| `FIKUA_REGISTRATIONS` | *(unset)* | the services of this issuer in the register, `<identifier>/<service>,...`. Their registration certificates go in `issuer_info`. One issuer is one provider: another provider needs its own instance, with its access certificate |
| `FIKUA_REGISTRAR_URL` | `https://ohvea-registrar.fikua.com` | that register |
| `FIKUA_WALLET_PROVIDERS_LIST_URL` | `https://ohvea-trust.fikua.com/lote/wallet-providers` | the trusted list (LoTE) of Wallet Providers. The issuer accepts a wallet attestation (WIA) only when the list names its signer. Without a valid list it answers 503 |
| `FIKUA_LIST_SIGNER_FILE` | *(unset)* | PEM certificate that signs the trusted lists. Unset: the signer of the Ohvea sandbox lists, built in |
| `FIKUA_TEST_WALLET_PROVIDERS_FILE` | *(unset)* | PEM file of Wallet Providers accepted besides the list, for conformance tests and local development only. Who has one of those keys can attest any wallet |
| `FIKUA_ATTESTATION_REGISTRY_URL` | `https://ohvea-attestation-registry.fikua.com` | scheme catalogue source |
| `FIKUA_ISSUABLE_SCHEMES` | `urn:eudi:pid:1,urn:fikua:padro:barcelona:1` | schemes this issuer builds configurations for (the identification form renders their claims) |
| `FIKUA_DSS_URL`, `FIKUA_DSS_CLIENT_ID`, `FIKUA_DSS_CLIENT_SECRET`, `FIKUA_DSS_CREDENTIAL_ID`, `FIKUA_DSS_CREDENTIAL_PASSWORD` | *(unset)* | the default signer: remote signing through Fikua Sign (CSC v2.1 `signHash`). It signs every scheme without its own signer, and the status list |
| `FIKUA_SIGNERS` | *(unset)* | schemes with their own signer, `<scheme id>=<NAME>,...` (for example `urn:fikua:padro:barcelona:1=PUB_EAA`). Each NAME needs `FIKUA_DSS_<NAME>_CLIENT_ID`, `_CLIENT_SECRET`, `_CREDENTIAL_ID` and `_CREDENTIAL_PASSWORD`. A scheme must be issuable; a wrong entry stops the issuer. `issuing_authority`, `issuing_country` and `x5c` come from each signer's certificate, and `/oid4vci/v1/jwks` publishes every signer's key |
| `FIKUA_KEY_LEVEL` | `iso_18045_basic` | the lowest level of the keys of a wallet, from its key attestation. `none` accepts keys without attestation: local development and conformance tests only |
| `FIKUA_SELF_DECLARED_DATA` | *(unset)* | `1` lets a person without an offer write the data of the credential, and nobody checks it. Demos and conformance tests only |
| `FIKUA_PID_LOGIN_CLIENT_ID` | *(unset)* | client of the relying party's OpenID Provider that identifies with their PID the person who asks for a padró. Unset: the padró needs an offer |
| `FIKUA_PID_LOGIN_ISSUER`, `FIKUA_PID_LOGIN_SCOPE` | `https://ohvea-relying-party.fikua.com/oidc/v1`, `padro_issuance_pid` | that provider, and its credential scope for the PID |
| `FIKUA_PID_LOGIN_WALLETS` | `https://ohvea-wallet.fikua.com` | origins of the wallets that can get a credential with the PID: the authorization code goes only to them |
| `FIKUA_RESIDENTS_FILE` | *(unset)* | JSON register of residents. Unset: the invented people of `internal/residents/test-residents.json` |
| `FIKUA_DISCLOSURE_POLICIES_FILE` | *(unset)* | JSON embedded disclosure policies by scheme. Unset: `internal/disclosure/policies.json` |
| `FIKUA_DB_URL` | *(unset)* | Postgres DSN for issuance records |
| `FIKUA_OPERATOR_ISSUER` | *(unset)* | the operators' identity provider (Keycloak realm URL, e.g. `https://auth.fikua.com/realms/ohvea`). Unset: the operator routes answer 503 to every request |
| `FIKUA_OPERATOR_AUDIENCE` | `FIKUA_BASE_URL` | expected `aud` of an operator token |
| `FIKUA_OPERATOR_GROUP` | `issuer-operators` | group an operator belongs to (claim `groups`) |
| `FIKUA_OPERATOR_JWKS_URL` | `<issuer>/protocol/openid-connect/certs` | the realm's keys; in a deployment, Keycloak on the internal network |
| `FIKUA_OPERATOR_TOKEN_URL` | `<issuer>/protocol/openid-connect/token` | the realm's token endpoint (its revocation endpoint is next to it); in a deployment, Keycloak on the internal network |
| `FIKUA_OPERATOR_CLIENT_ID`, `FIKUA_OPERATOR_CLIENT_SECRET` | *(unset)* | the portal's backend: confidential client of the realm, redirect URI `<FIKUA_BASE_URL>/operator/callback` |
| `FIKUA_OPERATOR_SESSION_KEY` | *(unset)* | 32 random bytes, base64: encrypts the session cookies (AES-256-GCM) |
| `FIKUA_OPERATOR_PORTAL_URL` | *(unset)* | the issuer portal, the only origin whose requests may carry the session cookie. The four session variables are set together or not at all |

Generate the access-token key with:

```sh
openssl ecparam -genkey -name prime256v1 -noout -out certs/as-key.pem
```

## Run

```sh
make run          # http://localhost:8080
```

## API

- `GET /.well-known/openid-credential-issuer` — OID4VCI metadata (no `authorization_servers`: the issuer is its own AS).
- `GET /oid4vci/v1/jwks` — public JWK Set of the credential-signing key.
- `GET /oid4vci/v1/issuance/fields?credential_type=…` — the fields a person fills in for that credential, from its scheme in the attestation registry.
- `POST /oid4vci/v1/issuance` — *operator* — trigger an issuance with the subject's data (checked against those fields), returns a `credential_offer_uri` (by-reference authorization_code credential offer) and the `activation_code` that the person needs to accept it.
- `GET /oid4vci/v1/credential-offer/{id}` — resolves a `credential_offer_uri` to its Credential Offer JSON.
- `GET /oid4vci/v1/issuance` — *operator* — paginated, sortable issuance record listing.
- `POST /oid4vci/v1/nonce` — c_nonce issuance (OID4VCI §7), DPoP-validated when an access token is presented.
- `POST /oid4vci/v1/credential` — credential issuance (SD-JWT VC or mdoc), a batch of up to 10 with a key attestation.
- `POST /oid4vci/v1/notification` — no-op per OID4VCI §10.1 (this issuer doesn't yet track notification_id).
- `GET /.well-known/oauth-authorization-server` — RFC 8414 metadata of the in-process AS.
- `GET /oid4vci/v1/as/jwks` — public JWK Set of the access-token key (the AS's `jwks_uri`; not the credential key above).
- `POST /oid4vci/v1/par` — Pushed Authorization Request.
- `GET /oid4vci/v1/authorize` — resolves a PAR `request_uri` into an authorization code, or redirects to identification.
- `POST /oid4vci/v1/token` — authorization_code and refresh_token grants, DPoP-bound RFC 9068 JWT. The refresh token gets new copies of the credential for 30 days, only for the same wallet.
- `POST /oid4vci/v1/credential/revoke` — the wallet revokes its credentials: form `refresh_token`, with the wallet attestation and DPoP headers of the token endpoint.
- `GET /wallets`, `GET /disclosure-policies/{name}` — public pages: the accepted wallets, and who may ask for a credential.
- `GET /oid4vci/v1/status-list/pid` — the status list, public. A JWT; with `Accept: application/statuslist+cwt`, a CWT for the credentials in mdoc, with one bit for each status. The status of an mdoc is in its MSO, not in an element.
- `POST /oid4vci/v1/issuance/{id}/revoke` — *operator* — revoke an issued credential (status list entry INVALID). A short-lived credential (Rulebook `revocation: not_applicable_short_lived`, such as the padró) has no status list entry and cannot be revoked.
- `GET /operator/login`, `GET /operator/callback` — the portal's sign-in (code flow with PKCE against the realm, then `303` back to the portal).
- `GET /operator/session` — `{"name"}` of the signed-in operator, or `401`.
- `POST /operator/logout` — ends the session and revokes the refresh token; returns the Keycloak `logout_url` for the browser.
- `GET /identify/?session=…` — the identification page; its form posts to `POST /identify/complete` or `POST /identify/reject`, which answer with a `303` redirect (browser-facing, not wallet-facing). For a request that comes from a credential offer, the same page asks the person to accept (`POST /identify/accept`) or reject the offer. A credential of the register (padró) asks for the PID instead: `POST /identify/pid` goes to the relying party and `GET /identify/pid/callback` comes back. An offer has one answer and expires after 15 minutes; a used, rejected or expired one gives an error page.
- `GET /health` — health check (reports `degraded` if the attestation-registry catalogue refresh is stale).
- `GET /openapi.yaml` — OpenAPI spec.

The *operator* routes need an operator's session cookie from the portal, or
`Authorization: Bearer <access token>` of the operators' identity provider (Keycloak, realm `ohvea`): ES256, `iss` and
`aud` as configured, `typ` `Bearer`, and the operators' group in `groups`.
The issuer fetches the realm's keys on first use, every 10 minutes, and when
a token names an unknown key (at most once every 30 seconds). The token comes
from the issuer portal's backend; the browser never holds it.

The issuer is the portal's backend (BFF). The session cookie
(`__Host-ohvea-operator`: `Secure`, `HttpOnly`, `SameSite=Strict`, host-only)
holds the access and refresh tokens, encrypted with AES-256-GCM. A request
with it must carry `Origin: <FIKUA_OPERATOR_PORTAL_URL>`: other sites of
fikua.com are the same site, so `SameSite` alone does not stop them. Only that
origin gets `Access-Control-Allow-Credentials`. The access token is renewed
with the refresh token 30 seconds before it expires; the session ends with
the refresh token (Keycloak's SSO session). The audit
events `issuance.created` and `credential.revoked` carry the operator's
Keycloak id (`operator.id`).

## UI

The issuer serves one page: the identification page of its authorization
flow. `/authorize` redirects a browser there when the authorization request
has no issuance record yet. The server renders it with `html/template`
(`web/templates/identify.html`) and it has no JavaScript: the form posts
back and every answer is a redirect. The manual form works.
Identification by X.509 client certificate is **not ported**: it needs an
mTLS route in Traefik first (see the `TODO(x509)` in
`internal/httpapi/identify.go`).

The issuance portal (credential picker, issuance form, records browser) is
not part of this service. It is the frontend `web/issuer-portal`, served
from Cloudflare (`ohvea-issuer-portal.fikua.com`), and it calls this API
cross-origin.

## Retention

The issuer deletes the subject's data by itself (`internal/issuance/retention.go`):
within an hour after a credential is issued, and within 24 hours in any other case
(an offer nobody accepted, a failed issuance). An issued record stays without data
while its credential can be revoked: until a day after it expires. The record of a
credential that cannot be revoked (short-lived) is deleted within 24 hours. For
a reissue, a copy stays 30 days, sealed with a key that comes from the refresh token of the
wallet: the issuer cannot open it alone (`internal/issuance/reissue.go`). The
operator's list does not show a deleted record. The privacy policy of `ohvea.fikua.com` publishes the
two limits, and a test checks that the purge keeps them.

## Persistence

Issuance records persist to Postgres when `FIKUA_DB_URL` is set (a
Go-native DSN, e.g. `postgresql://user:pass@host:5432/dbname` — not the
`jdbc:postgresql://` format `fikua-lab`'s Java services use). The schema
(`db/schema.sql`) is embedded in the binary and applied idempotently at
boot — no external migration tool. Without `FIKUA_DB_URL`, issuance
records fall back to an in-memory store (data lost on restart) — fine for
local development, not for a real deployment. Sessions (PAR requests,
authorization codes, revoked-token denylist, nonces) always stay in-memory,
matching the Java issuer.

## Build

```sh
make build        # bin/issuer, static binary, no CGO
```

Docker image is built `FROM scratch` — no runtime dependencies, single
static binary.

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

Public at `https://ohvea-issuer.fikua.com` — a plain Cloudflare-proxied A
record straight to Traefik, same pattern as `fikua-lab-attestation-registry`.
No Cloudflare Access, no Tunnel, no Worker in front.

## License

Apache-2.0. See [LICENSE](LICENSE).

## Credential data

The issuer builds every credential from its scheme in the attestation
registry (`internal/claimset`, `internal/issuance/encode.go`). Each claim of
the registry has a `valueType` and a `source`:

- **Subject claims** are the person's data: the portal and the
  identification page ask for them, and the issuer checks them (required,
  date, country code, list of countries, place of birth, allowed values).
  The data is stored by data identifier, so one record can be issued as
  SD-JWT VC and as mdoc.
- **Issuer claims** are set by the issuer and never asked for:
  `issuing_authority` and `issuing_country` (O and C of the signing
  certificate), `issuance_date`, `expiry_date` (from the rulebook's maximum
  validity, else one year), `document_number` when the scheme gives it to
  the issuer, and fixed values of the scheme (`attestation_legal_category`).
- **Portrait.** CIR 2024/2977 lets the person decline the portrait. This lab
  does not collect one: the issuer sets it empty.

The SD-JWT VC uses the scheme's `vct`; a claim with disclosability
`MUST NOT` stays visible, the others are selectively disclosable, and
nested claims (`address.locality`) are disclosed one by one inside their
object. The mdoc encodes dates as full-date, numbers as uint, lists as
arrays, the place of birth as a map and the portrait as a bstr.
