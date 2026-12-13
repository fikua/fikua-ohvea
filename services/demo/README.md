# Fikua Ohvea — demo backend

Backend (BFF) of the demo portal [`web/demo`](../../web/demo)
(`ohvea-demo.fikua.com`): each EUDI Wallet use case signs the person in
with Keycloak (realm `ohvea`, confidential client `ohvea-demo`) and keeps
the session in an encrypted `HttpOnly` cookie of this host
(`internal/platform/oidcsession`). Only the portal's origin may call it, with
credentials. No database.

## Use cases

Each case is a package with an id, which is also its path
(`/cases/<id>/...`), and registers its own routes (`internal/usecase`). A new
case is a new package and one line in `cmd/demo/main.go`.

| Case | Package | What it does |
| --- | --- | --- |
| `pid-access` | `internal/pidaccess` | Sign-in with the PID: `kc_idp_hint=eudi-wallet` sends the browser straight to the identity provider `eudi-wallet` (the relying party's OpenID Connect bridge, QR code). The session keeps the `sub` and only `given_name`, `family_name` and `birthdate`. A sign-in that did not come through `eudi-wallet` (claim `identity_provider`) is refused with `wallet_required`. |

Endpoints of a case, under `/cases/<id>/auth`: `GET login?return=/path`,
`GET callback`, `GET session` (the identity and its claims, or 401),
`POST logout` (returns Keycloak's `logout_url`). The ID token is checked
(ES256 with the realm's keys, `iss`, `aud`, `exp`, `nonce`).

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ADDR` | `:8080` | listen address |
| `FIKUA_BASE_URL` | `https://ohvea-demo-api.fikua.com` | this backend's URL; callbacks are `<base>/cases/<id>/auth/callback` |
| `FIKUA_FRONT_URL` | `https://ohvea-demo.fikua.com` | the demo portal, the only origin with CORS and a session |
| `FIKUA_OIDC_ISSUER` | *(required)* | the realm, `https://auth.fikua.com/realms/ohvea` |
| `FIKUA_OIDC_TOKEN_URL`, `FIKUA_OIDC_JWKS_URL` | Keycloak's of the issuer | in a deployment, Keycloak on the internal network |
| `FIKUA_OIDC_CLIENT_ID` | `ohvea-demo` | the realm's client |
| `FIKUA_OIDC_CLIENT_SECRET` | *(required)* | its secret |
| `FIKUA_SESSION_KEY` | *(required)* | 32 random bytes, base64: encrypts the session cookies |

Telemetry: `service.name` `fikua-ohvea-demo`; business operation
`pid_access.sign_in` (`rejected` with `wallet_required`, `error` with
`invalid_id_token`).

## Build

```sh
docker build -f services/demo/Dockerfile .
```

## License

Apache-2.0. See [LICENSE](../../LICENSE).
