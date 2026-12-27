# Policies of the issuer

What this issuer decides when the norm leaves the decision to the provider. It is a sandbox: the people are invented and nothing here is certified. The issuer publishes the wallets that it accepts at `/wallets`, and who may ask for a credential at `/disclosure-policies/<name>`.

## Who gets a credential

| Credential | How the person shows who they are | Where the data comes from |
|---|---|---|
| PID | An operator checks them in person, and gives them an offer and an activation code by separate ways (ARF ISSU_05, ISSU_18, ISSU_27a) | The operator, from the document of the person |
| Padró | They present their PID (ISSU_27a), or the same way as the PID | The register of residents (ISSU_27b). Only a person of the register gets it (ISSU_27c) |

- The activation code has 8 digits. Five wrong ones close the offer. The issuer keeps only its hash.
- With `FIKUA_SELF_DECLARED_DATA=1` a person writes their own data and nobody checks it. It is for demos and conformance tests.
- This is not a level of assurance High: that needs the procedures of the CIR (EU) 2015/1502, with real documents and trained people.

## Reuse of a credential (ARF ISSU_37, ISSU_38)

Method A, once only. The wallet gets a batch of 10 credentials, each with its own key and its own status entry, and presents each one once. With 2 left it asks for more. Two verifiers cannot know from the credential that they saw the same person. When none is left and there is no connection, the wallet uses the last one again: a person must be able to identify.

## Life and dates

| Subject | Decision | Norm |
|---|---|---|
| Life of a credential | The maximum of its Rulebook. A PID ends before the wallet provider stops giving the status of the wallet | TS3 §2.4.3 |
| Technical start (`nbf`, `validFrom`) and administrative issuance date | The issuer does not promise that they are the same. A verifier uses the technical one to know whether the credential is valid, and never to know since when the person has the right | ARF PID_13, PID_20 |
| Precision of the dates | The technical dates are whole hours, so that they do not tell that two credentials are of the same batch | ARF ISSU_36 |
| A new copy | Up to 30 days after the issuance, with the refresh token of the same wallet and without a new identification. Then the person identifies again | ARF ISSU_65 |

## Revocation (ARF VCR_05)

A revocation is for ever, and the list changes at once. A credential of less than 24 hours (the padró) is not revoked: it ends.

| Cause | Who decides | How long |
|---|---|---|
| The person asks, from the wallet or to an operator | The person. No reason is needed (VCR_07a) | At once |
| The wallet provider revokes the wallet, only for the PID (WURevocation_18) | Nobody: the issuer looks at the status every 6 hours | 6 hours |
| The data are wrong or changed | An operator | 24 hours |
| The keys of the issuer are not safe, or the disclosure policy changes (EDP_11) | An operator, for all the credentials | 24 hours |
| Death of the person, or an order of an authority | An operator | 24 hours |

**Chaining (WURevocation_19).** The revocation of a wallet revokes its PID. It does not revoke an attestation that is not a PID: its key is lost with the wallet, so nobody can present it.

## Management of the PID (ARF ISSU_67)

| Subject | Decision |
|---|---|
| Policy | NCP+ of ETSI EN 319 411-1 is the reference, with the requirements of ETSI TS 119 471 for a provider of attestations. The sandbox follows its structure and is not audited |
| Signing key | In Fikua Sign, never in this service. A separate seal for each kind of credential |
| Operators | Personal accounts of the group `issuer-operators`. Each issuance and each revocation goes to the audit log with the identifier of the operator, without data of the person |
| Data of the person | Deleted one hour after the issuance. For a new copy they stay 30 days, encrypted with a key that only the wallet has |
| End of the service | The status lists stay until the last credential ends. The entry of the trusted list is then withdrawn |
