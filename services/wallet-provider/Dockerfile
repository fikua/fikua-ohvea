# Build context: the repository root (one Go module for every service).
FROM golang:1.26-alpine AS build
WORKDIR /src
# PKCS#11 needs cgo: the binary is linked to musl, and both stages are Alpine.
RUN apk add --no-cache gcc musl-dev
COPY go.mod go.sum ./
RUN go mod download
COPY pkg/ ./pkg/
COPY internal/ ./internal/
COPY services/wallet-provider/ ./services/wallet-provider/
RUN CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /out/wallet-attestations ./services/wallet-provider/cmd/wallet-attestations
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/healthcheck ./services/wallet-provider/cmd/healthcheck

FROM alpine:3.23
# SoftHSM2: the token with the credential keys (fikua-docs ADR 0023), with its
# library at /usr/lib/softhsm/libsofthsm2.so. The CA certificates are for the
# calls to Fikua Sign.
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates softhsm \
 && addgroup -S -g 65532 nonroot && adduser -S -u 65532 -G nonroot nonroot \
 && install -d -o nonroot -g nonroot -m 0700 /var/lib/softhsm/tokens
COPY --from=build /out/wallet-attestations /wallet-attestations
COPY --from=build /out/healthcheck /healthcheck
# The files of the token are the keys, encrypted with the PIN. Back them up.
VOLUME /var/lib/softhsm/tokens
USER nonroot
EXPOSE 8080
# GET /health (OBS-17, DEP-10). Traefik routes only to healthy containers:
# --start-interval makes a new one healthy seconds after it is ready.
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --start-interval=2s --retries=3 CMD ["/healthcheck"]
ENTRYPOINT ["/wallet-attestations"]
