.PHONY: run build test fmt vet

# Local run: signs with a throw-away key.
run:
	REGISTRAR_DEV_SIGNER=1 REGISTRAR_BASE_URL=http://localhost:8080 go run ./cmd/registrar

build:
	go build -trimpath -ldflags="-s -w" -o bin/registrar ./cmd/registrar

test:
	go test ./...

fmt:
	gofmt -l .

vet:
	go vet ./...
