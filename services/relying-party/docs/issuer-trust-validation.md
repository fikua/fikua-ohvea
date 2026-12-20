# Issuer trust validation

The Verifier accepts a credential only when its issuer is in the trusted list of that credential type. The code is in [`internal/trust`](../../../internal/trust) at the root of the repository, shared with the issuer.

## How it works

1. The credential type (the SD-JWT VC `vct` or the mdoc `docType`) selects a scheme in the catalogue of attestations (`FIKUA_REGISTRY_URL`). Its `trustedAuthorities` entry of type `etsi_tl` with `isLoTE` names the list.
2. The Verifier downloads the list, a LoTE (ETSI TS 119 602), and checks its signature with the configured list signer. It never uses a certificate that the list brings. It refuses an expired list (`NextUpdate`) and an older sequence number.
3. The issuer certificate must be an `Issuance` service of a provider in the list, or be issued by one that is a CA. A service with a status other than `notified` does not count.
4. If the credential has a `status`, the Status List Token must be valid: signature, `typ`, `sub`, `iat` and `exp`. Its signer must be a `Revocation` service of the same provider.

Anchors of one type are not used for another type (ARF 3.0, OIA_12 to OIA_15, PPNot_03a, PuBPNot_05).

The catalogue and the lists stay in memory for one hour. If a download fails, the Verifier uses the copy it has until the list expires, and tries again after one minute. Without a valid list, it refuses the credential.

## Conformance tests

The OpenID conformance suite signs the credentials it presents, so its issuer is in no list. `FIKUA_TEST_ISSUERS_FILE` names a PEM file of issuers accepted for every type, besides the lists. Who holds one of those keys can make any credential that this Verifier accepts. The service logs a warning at start-up when the file is set.

## Not done

- ETSI TS 119 612 (LoTL and national trusted lists), needed for QEAA providers.
- The revocation state of the issuer's own certificate (CRL).
- The status list of an mdoc credential, and Attestation Revocation Lists.
- A download of the status list that does not depend on each presentation (ARF 3.0, VCR_15).
