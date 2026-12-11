# pkg/cscclient

Go client for the Cloud Signature Consortium (CSC) API v2.0, as exposed by
[Fikua Sign](https://github.com/fikua/fikua-sign-service). It was the repository
`fikua/fikua-dss-csc-client-go` (archived); its history is kept here.

Each consumer authenticates as one tenant (`ClientID`/`ClientSecret` +
`CredentialID`/`CredentialPassword`). `NewSigner` gives a `crypto.Signer` backed by a
remote-held key (signHash); `SignDoc` asks the DSS to build an AdES signature
(signDoc: JAdES, XAdES or CAdES, baseline B).

## What lives here

```text
.
├── client.go   Raw CSC v2.0 calls: OAuth2 token, credentials/info,
│               credentials/authorize, signatures/signHash and
│               signatures/signDoc (JAdES, XAdES, CAdES baseline B)
├── signer.go   crypto.Signer adapter over Client, plus LeafDER() for
│               x5c JOSE header construction
└── integration_smoke_test.go   Live test against a real DSS instance,
    skipped unless FIKUA_DSS_SMOKE_TEST=1
```

## Usage

```go
client := cscclient.New(cscclient.Config{
    BaseURL:            os.Getenv("FIKUA_DSS_URL"),
    ClientID:           os.Getenv("FIKUA_DSS_CLIENT_ID"),
    ClientSecret:       os.Getenv("FIKUA_DSS_CLIENT_SECRET"),
    CredentialID:       os.Getenv("FIKUA_DSS_CREDENTIAL_ID"),
    CredentialPassword: os.Getenv("FIKUA_DSS_CREDENTIAL_PASSWORD"),
})

signer, err := cscclient.NewSigner(ctx, client)
// signer implements crypto.Signer; signer.LeafDER(ctx) gets the tenant's
// own certificate for an x5c header.

// Or let the DSS build the AdES signature (CSC v2 signDoc, baseline B):
jws, err := client.SignDoc(ctx, lote, cscclient.FormatJAdES) // compact JAdES, enveloping
tl, err := client.SignDoc(ctx, tlXML, cscclient.FormatXAdES) // enveloped XAdES
```

## Why this exists

Originally implemented independently inside `fikua-lab-issuer` and
`fikua-lab-idp` (~200 near-identical lines in each), on the grounds that
CSC v2.0 is a frozen third-party HTTP contract and cross-repo version
pinning wasn't worth it for two consumers — see the git history of either
repo's `internal/cscclient` package for that original reasoning. Extracted
into its own module once a third consumer
([`fikua-lab-wallet-attestations`](https://github.com/fikua/fikua-lab-wallet-attestations))
appeared, per that decision's own stated condition.

## Consumers

- `fikua-lab-issuer` — signs SD-JWT VC / mdoc credentials.
- `fikua-lab-idp` — signs OID4VP Authorization Requests (JAR) as the
  Verifier role.
- `fikua-lab-wallet-attestations` — signs Wallet Instance Attestations
  (WIA).

Each consumer uses its own DSS tenant (`CredentialID`) — see
[`fikua-digital-signature-service`](https://github.com/fikua/fikua-digital-signature-service)'s
tenant provisioning rules.

## License

Apache-2.0. See [LICENSE](LICENSE).
