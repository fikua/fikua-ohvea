.PHONY: run build test fmt vet

# Local run: signs with a throw-away key and keeps the versions in memory.
run:
	TRUST_LISTS_DEV_SIGNER=1 TRUST_LISTS_BASE_URL=http://localhost:8080 go run ./cmd/trust-lists

build:
	go build -trimpath -ldflags="-s -w" -o bin/trust-lists ./cmd/trust-lists

test:
	go test ./...

fmt:
	gofmt -l .

vet:
	go vet ./...
