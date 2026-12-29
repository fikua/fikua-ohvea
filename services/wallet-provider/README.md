# Ohvea Wallet Provider

The Wallet Provider of the Ohvea wallet (ARF 3.0, EC TS3). It keeps the wallet
units, holds the keys of their credentials, and issues the two attestations
that an issuer asks for:

- **WIA** (Wallet Instance Attestation): the wallet is a unit of this provider,
  and it is not revoked.
- **KA** (Key Attestation): the keys of the credentials are in the remote key
  store of this provider.

Fikua Sign signs both, and their status lists. What the provider decides is in
[docs/policies.md](docs/policies.md).

## What lives here

```text
.
├── cmd/wallet-attestations   main(): configuration, signing key, HTTP routes
├── internal/config           environment-variable configuration
├── internal/httpapi          HTTP handlers
├── internal/units            wallet units, keys and status entries (PostgreSQL)
├── internal/walletprovider   activation, WIA, KA, remote signature, revocation
└── internal/wscd             the key store: a PKCS#11 token, or memory in a local run
```

## API

All paths start with `/wallet-provider`. A passkey ceremony has two calls:
`begin` returns `{id, options}` for the browser, `finish` takes
`{id, credential}`.

| Route | Who | What |
| --- | --- | --- |
| `POST /account/{begin,finish}` | anybody | activates a wallet unit; returns the session and the revocation code, once. `too_many_wallets` (429) after the limit of the network |
| `POST /login/{begin,finish}` | the person | opens a session: five minutes without use at most. With `unit_id` in `finish`, the passkey of another unit, or of none, gets `another_wallet`; `wallet_revoked` when the unit of `unit_id` is revoked |
| `POST /logout` | session | ends it |
| `POST /issue-wia` | session | `{client_id, jwk, wallet_version, status_period?}` → `{wia, expires_in}` |
| `POST /keys` | session | `{count, nonce, status_period?}` → `{keys: [{id, jwk}], key_attestation}`. Over a limit: `too_many_keys` (the wallet), `too_many_keys_today` (the new wallets), `too_many_keys_network` or `no_room` |
| `POST /keys/delete` | session | `{ids}` |
| `POST /sign/{begin,finish}` | session + passkey | signs `{items: [{key_id, digest}]}` (SHA-256) after a new passkey confirmation |
| `POST /revoke` | session and `{unit_id}`, or `{code}` | revokes the wallet unit, for ever. `unit_id` is the unit that the wallet knows: with the passkey of another one, the answer is `another_wallet` |
| `GET /units`, `POST /units/{id}/revoke` | operator | every wallet unit with its number of keys, and the same revocation |
| `GET /status-lists/{wia,ka}` | public | Token Status List |
| `GET /certification` | public | says that nothing here is certified |

`GET /health` is the health check.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `ADDR` | `:8080` | listen address |
| `FIKUA_BASE_URL` | `https://ohvea-wallet-provider.fikua.com` | this Wallet Provider's own identifier (`iss` of every WIA) |
| `WALLET_URL` | `https://ohvea-wallet.fikua.com` | the wallet: `client_id` of its attestations and origin of its passkeys |
| `WALLET_NAME` | `Fikua Ohvea Wallet` | name of the wallet solution, as in the trusted list |
| `WALLET_VERSIONS_REFUSED` | *(empty)* | withdrawn versions, separated by commas |
| `WALLET_PROVIDER_DB_URL` | *(empty)* | PostgreSQL, required |
| `WSCD_PIN` | *(empty)* | secret, the user PIN of the token with the credential keys; required. Random, with 32 characters at least (`openssl rand -hex 32`): the codes of the networks come from it too, and with another PIN the wallets of before count apart |
| `WALLET_PROVIDER_LOCAL` | *(empty)* | `1` starts without a database and a PIN, for a local run: a restart loses the wallets, their keys and their revocations |
| `WALLET_PROVIDER_MAX_KEYS` | `3000` | credential keys of all the wallets together. SoftHSM2 keeps them in memory, about 8 MB for each 1000: give the container 128 MB. A wallet has 200 keys at most. In its first day it has 60, and all the new wallets together have half of the room. The keys of a wallet that nobody opens for 90 days are destroyed. The log has `wscd.nearly_full` over 80 %, `wscd.network_full` when a network has all of its keys, and `wscd.full` when the room of all the wallets, or that of the new ones, ends: `GET /units` says who has the keys |
| `WALLET_PROVIDER_MAX_NEW_WALLETS` | `5` | wallets that one network can activate in 24 hours: an IPv4 address or an IPv6 /48, from `Cf-Connecting-Ip`. The count is in memory only. More for a demonstration where many people share one network |
| `WALLET_PROVIDER_MAX_NETWORK_KEYS` | `300` | credential keys of all the wallets that one network activated. The database keeps a code of the network, not its address ([docs/policies.md](docs/policies.md)). More for a demonstration, too, and for a mobile network, where many phones share one address |
| `WSCD_LABEL` | `ohvea-wallet-units` | label of the token |
| `WSCD_LIBRARY` | `/usr/lib/softhsm/libsofthsm2.so` | PKCS#11 library. An HSM is another library |
| `OPERATOR_ISSUER`, `OPERATOR_JWKS_URL`, `OPERATOR_AUDIENCE`, `OPERATOR_GROUP` | *(empty)* | who may revoke a unit; empty: nobody |
| `FIKUA_DSS_URL` | *(required)* | Fikua DSS base URL |
| `FIKUA_DSS_CLIENT_ID` | *(required)* | this tenant's CSC v2.0 OAuth2 client id |
| `FIKUA_DSS_CLIENT_SECRET` | *(required)* | this tenant's CSC v2.0 OAuth2 client secret |
| `FIKUA_DSS_WALLET_PROVIDER_CREDENTIAL_ID` | `sandbox-wallet-provider-ohvea-001` | this tenant's DSS signing credential id |
| `FIKUA_DSS_CREDENTIAL_PASSWORD` | *(required)* | this tenant's DSS credential password |

There is no local signing key: without Fikua Sign this service does not start.

## The credential keys

The keys are made in a SoftHSM2 token of this service and sign there ([ADR 0023](https://github.com/fikua/fikua-docs/blob/main/docs/infra/07_architecture_principles/adrs/0023-softhsm-key-store.md)). The database only has the identifier of each key. SoftHSM2 is software: it has no certification, and the key attestations say so (`iso_18045_basic`).

The token must exist before the first start. Its folder, `/var/lib/softhsm/tokens`, is a volume: back it up.

```sh
softhsm2-util --init-token --free --label ohvea-wallet-units --pin … --so-pin …
```

## Build

It needs cgo and a C compiler. The tests of the token need SoftHSM2; without it they are skipped, and in CI they fail.

```sh
go build ./cmd/wallet-attestations
```

## License

Apache-2.0. See [LICENSE](LICENSE).
