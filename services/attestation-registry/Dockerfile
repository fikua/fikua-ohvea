# Build context: the repository root (one Go module for every service).
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY pkg/ ./pkg/
COPY internal/ ./internal/
COPY services/attestation-registry/ ./services/attestation-registry/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/registry ./services/attestation-registry/cmd/registry
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/healthcheck ./services/attestation-registry/cmd/healthcheck

FROM scratch
COPY --from=build /out/registry /registry
COPY --from=build /out/healthcheck /healthcheck
EXPOSE 8080
# GET /health (OBS-17, DEP-10). Traefik routes only to healthy containers:
# --start-interval makes a new one healthy seconds after it is ready.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s --retries=3 CMD ["/healthcheck"]
ENTRYPOINT ["/registry"]
