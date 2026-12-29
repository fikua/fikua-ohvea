# fikua-lab-idp

Fikua Relying Party for the Fikua Lab EUDI Wallet ecosystem: an **OID4VP
Verifier** and an **OpenID Provider** (an OpenID Connect bridge whose
login method is presenting a credential to that Verifier).

Standalone Go service (single binary). It no longer runs an OAuth 2.0
authorization server: the OID4VCI authorization server (PAR, authorize,
token, end-user identification) runs inside the Credential Issuer, see
[`../issuer`](../issuer).

## Run

```sh
make run          # http://localhost:8080
```

Requires an EC P-256 private key at `$FIKUA_CERTS_DIR/idp-key.pem`
(default `./certs`), which signs the OpenID Provider's ID Tokens — the
service refuses to start without one, rather than signing with a
throwaway key. Generate one with:

```sh
openssl ecparam -genkey -name prime256v1 -noout -out certs/idp-key.pem
```

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ADDR` | `:8080` | listen address |
| `FIKUA_BASE_URL` | `https://ohvea-relying-party.fikua.com` | this service's own URL: base of the OpenID Provider issuer (`/oidc/v1`) and default of `FIKUA_VERIFIER_BASE_URL` |
| `FIKUA_VERIFIER_BASE_URL` | `FIKUA_BASE_URL` | the Verifier's identifier (host becomes the `client_id`; prefixes `request_uri`/`response_uri`) |
| `FIKUA_CERTS_DIR` | `./certs` | key material: `idp-key.pem` (OpenID Provider ID Token key, required); `access-key.pem` + `access-cert.pem` (Verifier, see below) |
| `FIKUA_WALLET_URL` | *(unset)* | a web wallet that takes an OID4VP request on its own URL (`<url>/?client_id=…&request_uri=…`). The bridge's login page links to it as well as to `openid4vp://`, which a web app cannot receive |
| `OIDC_CLIENTS_PATH` | *(unset)* | path to the OpenID Connect Relying Party registry YAML (see `oidcclients.yaml.example`) — unset disables the whole `/oidc/v1/*` bridge; requires the Verifier (`access-key.pem`) |
| `FIKUA_REGISTRATION` | *(unset)* | this service in the register, `<identifier>/<service>`. With it, every request names a registered intended use and carries its certificate in `verifier_info`, and the API takes only the `api_clients` of `OIDC_CLIENTS_PATH`. Unset: none of that, for local runs and conformance tests |
| `FIKUA_REGISTRAR_URL` | `https://ohvea-registrar.fikua.com` | that register |
| `FIKUA_REGISTRY_URL` | `https://ohvea-attestation-registry.fikua.com` | the catalogue of attestations, which names the trusted list of every credential type |
| `FIKUA_LIST_SIGNER_FILE` | *(unset)* | PEM certificate that signs the trusted lists. Unset: the signer of the Ohvea sandbox lists, built in |
| `FIKUA_TEST_ISSUERS_FILE` | *(unset)* | PEM file of credential issuers accepted besides the trusted lists, for conformance tests only |

### Verifier access certificate

The Verifier signs its Request Objects (JAR) with the private key of its own wallet-relying-party access certificate (ETSI TS 119 411-8), which the service holds itself:

- `access-key.pem`: EC P-256 private key (PKCS#8 or SEC 1). If absent, the `/oid4vp/v1/*` routes are not registered.
- `access-cert.pem`: PEM chain, leaf first, then any intermediates. The trust anchor (the access-certificate provider's CA, listed in the LoTE) must not be in it (HAIP 6.1.1). It becomes the `x5c` header, and the `client_id` is `x509_hash:` of the leaf.

At start-up the service fails if the key does not match the leaf, the leaf is not valid now, it lacks `digitalSignature`, or its DNS SANs do not include the host of `FIKUA_VERIFIER_BASE_URL`.

## API

OpenAPI 3.0 spec (Verifier endpoints) at
[`docs/openapi.yaml`](docs/openapi.yaml), served live at `/openapi.yaml`
and browsable in the Ohvea explorer (`ohvea-explorer.fikua.com`).

- `GET /health` — health check.
- `POST /oid4vp/v1/session` — create a verification session (Verifier; only when `access-key.pem` is present).
- `GET|POST /oid4vp/v1/request/{id}` — the signed Request Object a wallet fetches.
- `POST /oid4vp/v1/response` — the wallet's `direct_post` / `direct_post.jwt` response.
- `GET /oid4vp/v1/result/{id}` — verification result, polled by the verification frontend. The session id is in the QR code, so the claims come only with `Authorization: Bearer <result_token>` (the token from the session creation); without it the result has the status only.
- A session takes one response. A second response for a completed session is refused, and the first outcome stays.
- **Retention.** The presented credential is never stored. The session, with the verified claims, is deleted from memory 5 minutes after it starts, also when nobody reads the result. The session of a login is deleted as soon as the login has its claims. A login request of the OpenID Connect bridge, with the claims a `release_claims` client receives, is deleted when the client gets its token, or after 5 minutes. A code lasts 1 minute, and a refresh token (it holds only the random `sub`) 30 minutes. This cannot be switched off: the privacy policy publishes it.

### Checks on an SD-JWT VC

- **Requested claims.** A claim inside an object is requested with dots: `address.locality`. The result has the same structure as the credential: `{"address": {"locality": "…"}}`. A requested claim that is always visible is in the result too. A claim that nobody requested is accepted, but never leaves the Verifier. A presentation without a requested claim is refused, and the answer names it. An object or an array that comes empty counts as missing.
- **Structure (RFC 9901 §7.1).** Refused: a disclosure that the issuer did not sign, a claim or a digest that repeats, a reserved name (`_sd`, `...`), a claim that must always be visible (such as `exp` or `status`) in a disclosure, a `typ` other than `dc+sd-jwt` or `kb+jwt`, and an `_sd_alg` other than `sha-256`.
- **Issuer certificate.** Refused when its CA revoked it, or when its revocation list cannot be consulted. See [`docs/issuer-trust-validation.md`](docs/issuer-trust-validation.md).
- **Validity period.** A credential with a past `exp` or a future `nbf` is refused. The clock skew is 5 minutes, the same as for an mdoc. Both claims are optional.
- **Status list.** The Verifier checks the status list that the credential names, also when the presentation is not valid (HAIP §7), and refuses a status that is not `VALID`. An mdoc has its status in the MSO: a status list or a list of revoked identifiers, both CWT with ES256, ES384 or ES512 (ARF 3.0 VCR_12; CIR (EU) 2024/2979, EAA-6.2.10.1). The signer of that list is a revocation service of the issuer in the trusted list, or is under the certificate that the MSO has for its list. If the MSO has none, it is under the certificate that signed the signer of the MSO. A list with a brainpool curve is refused.
  - **How long a revoked credential is still accepted: 5 minutes at most.** The Verifier keeps a verified list in memory until its `ttl`, its `exp` or 5 minutes, what comes first (ARF 3.0 VCR_15). It keeps 16 lists of up to 1 MiB; a longer list is downloaded each time. For the issuers of `FIKUA_TEST_ISSUERS_FILE` it downloads the list each time.
  - **Without reliable status (ARF 3.0 VCR_13, VCR_14).** Accepted: a credential with no status that is valid for 24 hours or less, because it expires before a revocation would arrive. Refused: one with no status that is valid for longer, a list that cannot be downloaded or checked, and any other mechanism. The risk: while the list of an issuer is not available, its credentials are refused. It is preferred to accepting a revoked one.
- **Status list download.** It has these limits:
  - The URI must be `https`, and the host must have a public address. The Verifier checks the address when it connects, and again on each redirect (3 at most). A status list on `localhost` or on a private network is refused, so a conformance suite that runs locally does not work with this check.
  - The response can have 4 MiB, and the decompressed list 16 MiB.

### OpenID Connect Core (`/oidc/v1/*`, when `OIDC_CLIENTS_PATH` is set)

A separate OpenID Connect Core 1.0 surface for classic web Relying
Parties (e.g. Decidim's own `omniauth-openid-connect`) that want a
standard browser-based login, backed by a verifiable-credential
presentation instead of a password. Built on
[`zitadel/oidc`](https://github.com/zitadel/oidc)'s `pkg/op` — an OpenID
Foundation-certified OP implementation — layered over this bridge's own
`op.Storage`; see `internal/oidcserver`'s package doc for the full design
and the client model.

- `GET /oidc/v1/authorize`, `POST /oidc/v1/oauth/token`, `GET
  /oidc/v1/.well-known/openid-configuration`, `GET /oidc/v1/keys`, `GET
  /oidc/v1/userinfo` — standard OpenID Connect Core / discovery
  endpoints, served by `zitadel/oidc` (endpoint paths are `zitadel/oidc`'s
  own defaults, not renamed).
- `GET /oidc/v1/login` — this bridge's own login page: resolves the
  AuthRequest's own `scope` against the registered credential-scope
  catalogue (see below), starts an OID4VP verification session for that
  credential's type/claims and shows the QR code of its Authorization
  Request (`openid4vp://?client_id=…&request_uri=…`, drawn on the server
  as SVG). The page has no JavaScript: it reloads itself every 2 s, and
  once the Verifier confirms a presentation it redirects (`303`) to the
  OpenID Connect callback. Template: `web/templates/login.html`.

Every registered client is a **public client** (`token_endpoint_auth_method:
none`) authenticated by mandatory PKCE (S256) — no client secrets are
issued or stored.

**Which credential a login presents is a property of the *scope*, not
the client** — per OpenID4VP 1.0 §5.5 ("Using Scope Parameter to Request
Presentations"), a scope value is an alias for a well-defined DCQL query,
and the mapping is published by this bridge (`credential_scopes` in
`oidcclients.yaml.example`), not fixed on a client's own registration.
The same `client_id` can request a different credential per login purely
by naming a different scope in its own `/authorize` call — e.g. one
Decidim installation asking for a Barcelona padró for one participatory
process and a Girona padró for another, with no separate client
registration per credential or locality. A credential scope's
`claims: []` (the intended Decidim configuration) means the ID Token's
`sub` is the only thing that login ever learns: a random value, new for
each login. It cannot be used to know the person again, or to compare
people between clients (ARF 3.0 OIA_16). A client that needs to know the
person again asks for a claim that identifies them, with
`release_claims: true`. See
`oidcclients.yaml.example` for the registry format.

A bridge login's verification session is *internal*: its session id is in
the QR code, so `GET /oid4vp/v1/result/{id}` answers its status only, never
the claims.

**Same device and another device.** The login page has two requests, because a
wallet cannot tell a link from a QR code:

| | Links of the page | QR code |
|---|---|---|
| Wallet | on this device | on another one |
| Answer to the wallet | `redirect_uri` to the login page, with a single-use `response_code` | nothing: the page continues by itself |
| It counts when | the person comes back to the browser that started the login (a cookie) with that code (HAIP §5.1, OpenID4VP §14.2) | it arrives |
| Somebody sends you their link or code | refused, and the presentation is deleted | **not detected**, also when the content of the code comes as a link |

Only the browser that starts the login (`/authorize`, which gives it a cookie)
can see the login page and get the authorization code. In another browser, the
address of the page answers 403. Browsers keep this cookie only over `https`, or
on `http://localhost` (not Safari): with any other `http` address, every login
answers 403.

What limits the last case: the request expires in 5 minutes, the wallet shows
who asks and for what, and the page warns about it. `same_device_only: true`
takes the QR code out for a client.

An API client does the same with `redirect_uri` in `POST /oid4vp/v1/session`:
see the OpenAPI document. Without it, the result counts when it arrives.

By default no client receives a disclosed claim, whatever the scope lists:
the ID Token carries only `sub`. A client registered with
`release_claims: true` receives, in its ID Token (never `/userinfo`), the
claims its login's credential scope lists, as the holder disclosed them.
The operator turns it on per client, on purpose: the Ohvea demo's Keycloak
(`ohvea-keycloak`) shows the PID's names and date of birth.

## Build

```sh
make build        # bin/idp, static binary, no CGO
```

## Docs

- [Policies](docs/policies.md): data, status of a credential and registration.

- [Issuer trust validation](docs/issuer-trust-validation.md) — how the Verifier
  checks a credential's issuer against the trusted lists, and what is missing.

## License

Apache-2.0. See [LICENSE](LICENSE).
