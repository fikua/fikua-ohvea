# Build context: the repository root (one Go module for every service).
FROM golang:1.26-alpine AS build
WORKDIR /src
RUN apk add --no-cache ca-certificates
COPY go.mod go.sum ./
RUN go mod download
COPY pkg/ ./pkg/
COPY internal/ ./internal/
COPY services/demo/ ./services/demo/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/demo ./services/demo/cmd/demo
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/healthcheck ./services/demo/cmd/healthcheck

FROM scratch
# Outbound HTTPS is not needed in production (Keycloak on the internal
# network), but the realm may be reached on its public URL elsewhere.
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/demo /demo
COPY --from=build /out/healthcheck /healthcheck
# No root: a numeric user with no rights (the image has no /etc/passwd).
USER 65532:65532
EXPOSE 8080
# GET /health (OBS-17, DEP-10).
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --start-interval=2s --retries=3 CMD ["/healthcheck"]
ENTRYPOINT ["/demo"]
