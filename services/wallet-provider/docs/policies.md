# Policies of the Wallet Provider

What this provider decides when the norm leaves the decision to it. It is a sandbox: nothing here is certified, and the page `/wallet-provider/certification` says so.

## Attestations

| Subject | WIA | KA (remote key store) | Norm |
|---|---|---|---|
| Who gets it | An active wallet unit, with a passkey confirmation of the last hour and a wallet version that is not withdrawn | The same | ARF WURevocation_03, WIAM |
| Life | 1 hour | 10 minutes | TS3: a WIA lives less than 24 hours |
| Use | One per authorization | One per issuance, for all the keys of the batch | ARF WUA_17: an issuer cannot follow a person from one issuance to the next |
| Status entry | One random entry each, never reused | The same | TS3 §2.4, ARF VCR_17 |
| Status is kept | 32 days, or what the issuer asks for, up to 800 days | The same | TS3: at least 31 days |
| Security that it declares | None | `iso_18045_basic` for keys and for the person | The key store is software. A higher level would be false |

There are no attestations for a local key store: the wallet keeps no credential key on the device.

## Revocation

A revocation is for ever. From the wallet, it needs a passkey confirmation of the last five minutes. It destroys the keys, and the lists change at once.

| Cause | Who decides |
|---|---|
| The person asks, from the wallet or with the revocation code | The person. No reason is needed |
| The device or the passkey is lost or stolen | The person, with the code |
| The provider knows that the unit is used by somebody else, or that its keys are not safe | An operator |
| The wallet solution is withdrawn | An operator, for all units |
| Death of the person, or an order of an authority | An operator |

A withdrawn **version** is not a revocation: that version gets no new attestation, and an update solves it. The next login of a revoked wallet says that it is revoked, and why.

## What is monitored

| Data | Why | How long |
|---|---|---|
| Version of the wallet, at each WIA | To know whether withdrawn versions are still in use | Only the last one, with the unit |
| Activation, attestations issued, revocations | Audit | As the logs of the platform |
| Errors of the service | To correct them | As the logs of the platform |

Not collected: name, address or e-mail of the person; issuers and verifiers they deal with; contents of credentials; model or state of the device. A browser does not tell whether a device is rooted, so this provider does not say that it checks it.

## Data of the person

A wallet unit is a random identifier, a passkey public key and its credential keys, in a SoftHSM2 token. A unit has at most 200 keys. When nobody opens the wallet for 90 days, its keys are destroyed: the wallet stays, and the person asks for the credentials again. The provider does not know who the person is. To sign, the wallet sends only a SHA-256 digest: the provider learns when a key is used, not for which verifier nor with which data.

## The network

Anybody can activate a wallet, and the key store is small. So the wallets of one network, an IPv4 address or an IPv6 /48, have a limit together: 5 new ones in 24 hours, and 300 keys. A connection with IPv4 and IPv6 counts as two networks. Some networks together can still fill the key store of 3000 keys, and five can fill the half that the new wallets have for one day.

| What | Where | How long |
|---|---|---|
| The address of who activates a wallet | In memory, for the limit of new wallets | 24 hours, and 6 more at most |
| A code of that network: HMAC-SHA256, with a key that comes from the PIN of the token | In the database, with the wallet unit, for the limit of keys | Until the wallet is revoked. The record of a wallet has no other end |
| The address of each request | In the access log of the reverse proxy, on the server. The log platform gets it without the address | Until the log turns: 150 MB |
| The address of who looks like an attacker | In the database of CrowdSec, which reads that log | As CrowdSec keeps its alerts |

The code tells that two wallets were activated from the same network. The address does not come out of it without the PIN, so the PIN has 32 characters at least, and has to be random.
