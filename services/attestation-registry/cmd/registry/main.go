// Command registry runs the Fikua Attestation Registry: a self-contained
// service exposing the ARF 3.0 / ETSI TS 119 472 Catalogue of Attestations
// over a JSON API (for the issuer and the relying party). The rulebook
// browser is the Ohvea explorer (web/explorer), not part of this service.
package main

import (
	"context"
	"crypto/x509"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/internal/platform/settings"
	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/internal/sign"
	"github.com/fikua/fikua-ohvea/pkg/cscclient"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/data/attestations"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/catalogue"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/web"
)

// listenAddr is the address the server listens on (ADDR, default :8080).
func listenAddr() string {
	if a := os.Getenv("ADDR"); a != "" {
		return a
	}
	return ":8080"
}

// baseURL is the public address of this service (FIKUA_BASE_URL). Traefik
// ends TLS, so a request cannot tell it.
func baseURL() string {
	if u := os.Getenv("FIKUA_BASE_URL"); u != "" {
		return u
	}
	return "https://ohvea-attestation-registry.fikua.com"
}

// The operator of the catalogue, as in the certificate of its seal.
const (
	sealName       = "Sandbox Attestation Catalogue Provider (TEST)"
	sealIdentifier = "VATES-00000000T"
	credentialID   = "sandbox-attestation-catalogue-ohvea-001"
)

// loadSeal gets the seal of the signed answers from Fikua Sign, or a
// throw-away one with REGISTRY_DEV_SIGNER=1. Without either, there is none and
// the rest of the service works.
func loadSeal(ctx context.Context, getenv func(string) string) (*sign.Seal, error) {
	if getenv("FIKUA_DSS_URL") == "" && getenv("REGISTRY_DEV_SIGNER") != "1" {
		return nil, nil
	}
	cfg, err := settings.NewReader(getenv).Sign("REGISTRY_DEV_SIGNER", credentialID)
	if err != nil {
		return nil, err
	}
	if cfg.UsesDevSigner() {
		slog.Warn("REGISTRY_DEV_SIGNER=1: the answers are signed with a throw-away key; never use this outside a local run")
		return sign.NewDev(sealName, sealIdentifier)
	}
	signer, err := cscclient.NewSigner(ctx, cfg.Client())
	if err != nil {
		return nil, err
	}
	der, err := signer.LeafDER(ctx)
	if err != nil {
		return nil, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return sign.NewSeal(signer, certificate, sealName, sealIdentifier)
}

func main() {
	if health.IsHealthcheck() {
		os.Exit(health.Probe(listenAddr()))
	}
	shutdownTelemetry, telErr := telemetry.Setup(context.Background(), "fikua-ohvea-attestation-registry")
	if telErr != nil {
		telemetry.Fatal("telemetry setup failed", "startup.telemetry", telErr)
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()

	addr := listenAddr()

	cat, err := catalogue.LoadFS(attestations.FS, ".")
	if err != nil {
		telemetry.Fatal("attestation catalogue not loaded", "startup.catalogue", err)
	}

	mux := http.NewServeMux()
	handler := httpapi.NewHandler(cat, baseURL(), web.OpenAPISpec)
	seal, err := loadSeal(context.Background(), os.Getenv)
	if err != nil {
		telemetry.Fatal("seal of the catalogue not loaded", "startup.seal", err)
	}
	if seal != nil {
		handler.WithSeal(seal, time.Now)
	} else {
		slog.Warn("no seal configured: the signed catalogue API (/api/v1/schemas) is not served")
	}
	handler.Routes(mux)

	slog.Info("listening", "addr", addr, "definitions", len(cat.All()))
	if err := http.ListenAndServe(addr, telemetry.HTTPHandler(httpapi.WithCORS(mux))); err != nil {
		telemetry.Fatal("server stopped", "server.stopped", err)
	}
}
