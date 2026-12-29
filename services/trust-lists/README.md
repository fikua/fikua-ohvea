# trust-lists

The simulated **scheme operator** of Fikua Ohvea. It builds, signs and publishes the Lists of Trusted Entities (LoTE, ETSI TS 119 602 V1.1.1) of the Ohvea trust framework, so wallets, issuers and relying parties can find their trust anchors. Everything is a simulation: no entity, address or phone number is real.

This version publishes **JSON LoTEs signed with compact JAdES Baseline B** (Annexes D to H require it). The List of Trusted Lists (LoTL) and the Trusted List (TS 119 612, XML, XAdES) will be new list kinds (`model.Kind`) with their own builder and signer, not a rewrite.

## Lists

All lists are signed by *Sandbox EU Scheme Operator (TEST)*, scheme territory `EU`, with the credential `sandbox-eu-scheme-operator-ohvea-002` of Fikua Sign.

| Name (URL id) | Profile | LoTEType | Entity and its services |
| --- | --- | --- | --- |
| `pid-providers` | Annex D | `http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList` | Sandbox PID Provider (TEST): issuance and revocation, both with the seal certificate |
| `pub-eaa-providers` | Annex H | `http://uri.etsi.org/19602/LoTEType/EUPubEAAProvidersList` | Sandbox PuB-EAA Provider (TEST), seal certificate |
| `wallet-providers` | Annex E | `http://uri.etsi.org/19602/LoTEType/EUWalletProvidersList` | Sandbox Wallet Provider (TEST): issuance and revocation, both with the wallet certificate |
| `access-certificate-providers` | Annex F | `http://uri.etsi.org/19602/LoTEType/EUWRPACProvidersList` | Sandbox Access Certificate Authority (TEST): the issuing CA `Sandbox Access CA OHVEA (TEST)`, never the root, for issuance and revocation (it signs its CRL) |
| `registration-certificate-providers` | Annex G | `http://uri.etsi.org/19602/LoTEType/EUWRPRCProvidersList` | Sandbox Registration Certificate Provider (TEST), seal certificate |
| `lists` | own (list of lists) | `https://ohvea-trust.fikua.com/lote-type/list-of-lotes` | none: `PointersToOtherLoTE` points to the five lists above |

The **QEAA provider has no LoTE**: its seal chains to a CA of the Trusted List (qualified), which is the trust source for qualified attestations.

### Rulebook lists

The profile `rulebook-eaa-providers` (our own) is for the providers of a non-qualified EAA that a rulebook trusts: ARF 6.3.2.4 lets a rulebook define its trust anchors, and a LoTE is the recommended way. No list uses it today: the Padró of Barcelona is a PuB-EAA, trusted through `pub-eaa-providers`. Its identifiers are under `https://ohvea-trust.fikua.com/` (they are identifiers, they do not change with `TRUST_LISTS_BASE_URL`):

- LoTEType `.../lote-type/rulebook-eaa-providers`
- StatusDeterminationApproach `.../status-determination/rulebook-eaa-providers`: the scheme operator lists the providers the rulebook owner approved.
- SchemeTypeCommunityRules `.../scheme-rules/rulebook-eaa-providers`
- ServiceTypeIdentifier `.../service-type/eaa-issuance`

The list of lists uses `.../lote-type/list-of-lotes`, `.../status-determination/list-of-lotes` and `.../scheme-rules/list-of-lotes`. Like a rulebook list it keeps no history and no service status (as Annexes D to G).

## What the annexes fix, and what we chose

Fixed by each annex (tested): LoTEVersionIdentifier 1, the LoTEType, StatusDeterminationApproach and SchemeTypeCommunityRules URIs of Annex C, SchemeTerritory `EU`, the ServiceTypeIdentifier (`.../SvcType/<kind>/Issuance` or `.../Revocation`), no `HistoricalInformationPeriod`, a pointer to the list itself, no `ServiceStatus` nor `StatusStartingTime`, `TETradeName` = organizationIdentifier of the certificate, the `.../ListOfTrustedEntities/<kind>/ES` URI in `TEInformationURI`, a history URI in `SchemeInformationURI`, a maximum of 6 months between issue and next update.

**Annex H (PuB-EAA) is different**, and we follow it: `HistoricalInformationPeriod` is `65535`, there is no pointer to the list itself, `ServiceStatus` is `.../PubEAAProvidersList/SvcStatus/notified` with a `StatusStartingTime`, `TETradeName` also carries a law reference (`OJ:ES:SANDBOX-SIMULATION`, a made-up one), the member state URI goes in the TE electronic address, and `SchemeInformationURI` has only the information URI. The status starting time is a fixed date in `lists.yaml`: the annex says a status time shall not be before the issue date, which a fixed date does not keep after a re-issue. A registrar will have to set it when it changes the status.

Open values we chose:

- Language: `en` only. Scheme name `EU:<title>` (clause 6.3.6).
- Scheme operator: `mailto:hola@fikua.com` and the web site `https://fikua.com/`; a postal address marked `SIMULATION`.
- Scheme information URI: the base URL (`TRUST_LISTS_BASE_URL`, default `https://ohvea-trust.fikua.com`) and `<base>/lote/<name>/history` for the previous instances. Distribution point: `<base>/lote/<name>`.
- `PolicyOrLegalNotice`: a `LoTELegalNotice` saying this is a simulation. The JSON schema types it as a plain string, not a multilingual one.
- TE contact: `hola@fikua.com`, the placeholder phone `tel:+34000000000`, the postal address of the operator, information URL `https://fikua.com/`; member state `ES`.
- The Sandbox Access CA has no organizationIdentifier in its certificate, so it has no `TETradeName` (the annex asks for one only where it exists).
- Pointer `MimeType`: Annex C registers none, so `application/jose` (RFC 7515 media type of a JWS) is used.
- Pointers carry the list signer certificate as ServiceDigitalIdentity (X509Certificates).
- `NextUpdate` = issue + 6 months for every list (the maximum of the annexes, also used for the lists of our own).
- Annex G and Annex C.2.2 write `WRPRCrovidersList` (sic) in the status determination URI; it is used as registered.

## Issuing

At start and then every 24 h (`TRUST_LISTS_INTERVAL`; after a failed pass, every 5 min), each list is built and a new version is issued, with sequence number +1 (the first is 1) and a new `ListIssueDateTime`, only when the **content** (entities and pointers, not the dates) changed, or `NextUpdate` is less than 30 days away. Before signing, the JSON is **validated against the official ETSI JSON schema** (draft-07, embedded in `internal/schema/files` with its licence). After signing, the signature is checked against the list signer certificate (and the payload against the LoTE) before the version is stored. The signing certificate must have C = SchemeTerritory and O = SchemeOperatorName (clause 6.8.0): checked at start.

`data/lists.yaml` is the source of truth, reviewed by PR; `data/certs/` holds the public certificates (named by role). At start the service parses each certificate and compares it with the entity: TE name = organizationName, `organization_identifier` = organizationIdentifier. A mismatch stops the service. A later registrar will replace the YAML: the model (`internal/model`) does not depend on it.

## Revocation services

A `revocation` service says which certificate signs the validity status information of what the entity issues (ARF 3.0 PPNot_03a, WPNot_03a, PuBPNot_05, RPACANot_03b). A validator takes the anchor of a status list or a CRL from it, not from the issuance service.

| List | Revocation service | Why |
| --- | --- | --- |
| `pid-providers` | The seal of the PID provider | The issuer signs its status list with that seal |
| `access-certificate-providers` | The access CA | The CA signs its own CRL |
| `wallet-providers` | The wallet certificate | The provider signs the status lists of its wallets with it. Without this service, the issuer refuses every wallet |
| `registration-certificate-providers` | The seal of the provider | It signs the status list of its certificates with that seal |
| `pub-eaa-providers` | None | The Padró is short-lived (24 h) and needs no revocation |

An entity has one issuance service and at most one service of each kind. Every service certificate must name the entity (organizationName and organizationIdentifier).

## Suspension and withdrawal

ARF GenNot_05, WPNot_06, RPACANot_06 and 07; CIR (EU) 2024/2980. An entity that is not to be trusted now keeps its entry in `data/lists.yaml`, with one more line at the end of `status_changes`: `status`, `since` and `reason`. No line is changed or deleted: a list that published one is not issued again without it, and the log says which line is missing. An entity can get an identifier later. A withdrawn entity that is notified again is another entry, after the first one. The lists with service status publish them as the history of each service (`ServiceHistory`), and a validator reads there the status of a date in the past. `since` is the moment of the decision, and is not in the future (the service does not start). The lists publish the date of the version that has the change for the first time, because a status cannot start before the list is issued again (TS 119 612, 5.5.5; TS 119 602, table H.3). The database keeps that date.

| Status | When | Effect |
|---|---|---|
| `suspended` | A security breach, a certificate of conformity that is not valid, or an open investigation. It can come back, with a `reinstated` line | Out of its list. In the lists with service status (PuB-EAA, and the trusted list of qualified providers), the services are `withdrawn` since the new version |
| `withdrawn` | The end of the activity, a breach that is not repaired in the time given, or the request of the entity | The same, for good. A new notification is a new entity |
| `reinstated` | The cause of a suspension ended | In its list again. The services have their first status again, since the new version |

1. Who can ask for it: the entity, its supervisory body, or the scheme operator.
2. The scheme operator tells the entity, with the reason, before the change. A breach that is being used does not wait.
3. Change the entity, review it in a PR and deploy. The service issues a new version at once; the verifier, the issuer and the wallet read it within one hour.
4. Do the same in the register when the entity is also there: suspend its services (`services/registrar`, `POST /operator/wrp/.../status`). Its registration certificates are revoked with that, and its access certificate has to be revoked in the CA.

## Trusted list of qualified providers

TS 119 612 V2.4.1, XML signed with XAdES Baseline B. `national_list` in `data/lists.yaml` is the Trusted List of the simulated member state (`tl-es`), and the List of the Lists (`lotl`) points to it. The European operator signs `lotl`; the national operator signs its own, with another seal (`TL_DSS_*`). Without that seal, neither is published. The version rules are those of the other lists. Both were valid against the ETSI XML schema on 27 December 2026.

An attestation type is qualified when its scheme, in the attestation registry, has a trusted authority `etsi_tl` with `isLoTE: false` and the address of `lotl`.

## HTTP (public, read-only)

| Route | |
| --- | --- |
| `GET /lote` | the scheme operator and every list with its latest version (JSON); the Ohvea explorer shows it |
| `GET /lote/{name}` | current signed LoTE, compact JWS, `application/jose` |
| `GET /lote/{name}.json` | current unsigned JSON, indented, for humans |
| `GET /lote/{name}/history` | versions of the list (JSON) |
| `GET /lote/{name}/{sequence}` | a past signed version |
| `GET /tl/lotl.xml`, `GET /tl/tl-es.xml` | the List of the Lists and the national trusted list, `application/vnd.etsi.tsl+xml` |
| `GET /` | redirects to the page that shows the lists (`TRUST_LISTS_INFO_URL`): the `SchemeInformationURI` of every list |
| `GET /health` | `application/health+json` |

Every response allows any origin (CORS): the lists are public and read-only. The service has no pages: `GET /` goes to the Ohvea explorer.

## Configuration

| Variable | Default | |
| --- | --- | --- |
| `ADDR` | `:8080` | |
| `TRUST_LISTS_BASE_URL` | `https://ohvea-trust.fikua.com` | base of the URLs inside the lists |
| `TRUST_LISTS_INFO_URL` | `https://ohvea-explorer.fikua.com/trust-lists` | page that shows the lists to people |
| `DATABASE_URL` | empty | PostgreSQL (schema `trust_lists`, created at start); empty keeps the versions in memory |
| `TRUST_LISTS_INTERVAL` | `24h` | |
| `FIKUA_DSS_URL`, `FIKUA_DSS_CLIENT_ID`, `FIKUA_DSS_CLIENT_SECRET` | | Fikua Sign (CSC v2) and its OAuth2 client |
| `FIKUA_DSS_CREDENTIAL_ID` | `sandbox-eu-scheme-operator-ohvea-002` | |
| `FIKUA_DSS_CREDENTIAL_PASSWORD` | | |
| `TL_DSS_CLIENT_ID`, `TL_DSS_CLIENT_SECRET`, `TL_DSS_CREDENTIAL_ID`, `TL_DSS_CREDENTIAL_PASSWORD` | the id is `sandbox-national-scheme-operator-ohvea-001` | the seal of the national scheme operator, C=ES and O=the name in `national_list`. Unset: no trusted list in XML |
| `TRUST_LISTS_DEV_SIGNER` | | `1` signs with a throw-away key when Fikua Sign is not configured. Local runs only; logs a warning |

Without Fikua Sign and without `TRUST_LISTS_DEV_SIGNER=1` the service refuses to start. Secrets are never logged. The signature is made by `pkg/cscclient` (`SignDoc`, format JAdES).

## Develop

```sh
make run     # local run on :8080 with the dev signer and no database
go test ./services/trust-lists/...
```

The PostgreSQL test runs when `TEST_DATABASE_URL` (set by CI) or `DATABASE_URL` is set.
