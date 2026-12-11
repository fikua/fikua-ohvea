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
| `FIKUA_CERTS_DIR` | `./certs` | holds `idp-key.pem` (ID Token signing key) |
| `FIKUA_DSS_URL` | *(unset)* | Fikua DSS that signs OID4VP Request Objects; unset disables the whole `/oid4vp/v1/*` Verifier |
| `FIKUA_DSS_CLIENT_ID`, `FIKUA_DSS_CLIENT_SECRET`, `FIKUA_DSS_CREDENTIAL_PASSWORD` | *(unset)* | DSS tenant credentials |
| `FIKUA_DSS_VERIFIER_CREDENTIAL_ID` | `fikua-verifier-001` | DSS credential used by the Verifier |
| `OIDC_CLIENTS_PATH` | *(unset)* | path to the OpenID Connect Relying Party registry YAML (see `oidcclients.yaml.example`) — unset disables the whole `/oidc/v1/*` bridge; requires `FIKUA_DSS_URL` also be set |

## API

OpenAPI 3.0 spec (Verifier endpoints) at
[`docs/openapi.yaml`](docs/openapi.yaml), served live at `/openapi.yaml`
and browsable at `/swagger`.

- `GET /health` — health check.
- `POST /oid4vp/v1/session` — create a verification session (Verifier; only when `FIKUA_DSS_URL` is set).
- `GET|POST /oid4vp/v1/request/{id}` — the signed Request Object a wallet fetches.
- `POST /oid4vp/v1/response` — the wallet's `direct_post` / `direct_post.jwt` response.
- `GET /oid4vp/v1/result/{id}` — verification result, polled by the verification frontend.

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
- `GET /oidc/v1/login`, `GET /oidc/v1/login/poll` — this bridge's own
  login step: resolves the AuthRequest's own `scope` against the
  registered credential-scope catalogue (see below), starts an OID4VP
  verification session for that credential's type/claims, renders the
  QR, and completes the OpenID Connect authorization once the Verifier
  confirms a presentation.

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
`sub` is the only thing that login ever learns: a stable, non-reversible
pseudonym derived from the presented credential's holder-binding key,
never anything disclosed by the credential itself. See
`oidcclients.yaml.example` for the registry format.

## Build

```sh
make build        # bin/idp, static binary, no CGO
```

## Docs

- [Issuer trust validation: LOTL and LoTE](docs/issuer-trust-validation.md) —
  what's needed to validate a presented credential's issuer against the
  EU's real trust infrastructure, and why it isn't built yet.

## License

Apache-2.0. See [LICENSE](LICENSE).
