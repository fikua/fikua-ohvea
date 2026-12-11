# Contributing

This is a small Go module (a CSC v2.0 client) shared across the Fikua Lab
services that sign against the Fikua Digital Signature Service. Changes
here affect every consumer, so please keep the following in mind.

## Before opening a PR

- `go build ./...`, `go vet ./...`, and `gofmt -l .` must be clean.
- `go test ./...` must pass. The live DSS integration test
  (`integration_smoke_test.go`) is skipped by default — run it with
  `FIKUA_DSS_SMOKE_TEST=1` (plus real tenant credentials) if your change
  touches request/response handling.
- CSC v2.0 is a frozen third-party spec (Cloud Signature Consortium API
  v2.0) — changes here should track this package's own bugs, not attempt
  to add functionality the spec doesn't define.

## Versioning

Tag releases with semver (`vX.Y.Z`) so consumers can pin a version in
their `go.mod`. A breaking change to `Config`, `Client`, or `Signer`'s
public API is a major version bump.

## Consumers

Before merging a breaking change, check it against every known consumer:
`fikua-lab-issuer`, `fikua-lab-idp`, `fikua-lab-wallet-attestations`.

## Reporting issues

Open a GitHub Issue on this repo. Include which consumer you hit the
problem from, if relevant.
