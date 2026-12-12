// Command registry runs the Fikua Attestation Registry: a self-contained
// service exposing the ARF 3.0 / ETSI TS 119 472 Catalogue of Attestations
// over a JSON API (for the issuer and the relying party). The rulebook
// browser is the Ohvea explorer (web/explorer), not part of this service.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/data/attestations"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/catalogue"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/health"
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
	httpapi.NewHandler(cat, web.OpenAPISpec).Routes(mux)

	slog.Info("listening", "addr", addr, "definitions", len(cat.All()))
	if err := http.ListenAndServe(addr, telemetry.HTTPHandler(httpapi.WithCORS(mux))); err != nil {
		telemetry.Fatal("server stopped", "server.stopped", err)
	}
}
