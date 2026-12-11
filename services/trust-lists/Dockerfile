# Build context: the repository root (one Go module for every service).
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY pkg/ ./pkg/
COPY services/trust-lists/ ./services/trust-lists/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/trust-lists ./services/trust-lists/cmd/trust-lists
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/healthcheck ./services/trust-lists/cmd/healthcheck

FROM scratch
COPY --from=build /out/trust-lists /trust-lists
COPY --from=build /out/healthcheck /healthcheck
EXPOSE 8080
# GET /health (OBS-17, DEP-10). Traefik routes only to healthy containers:
# --start-interval makes a new one healthy seconds after it is ready.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s --retries=3 CMD ["/healthcheck"]
USER 65534:65534
ENTRYPOINT ["/trust-lists"]
