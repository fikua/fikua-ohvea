// Command registry runs the Fikua Attestation Registry: a self-contained
// service exposing the ARF 3.0 / ETSI TS 119 472 Catalogue of Attestations
// over a JSON API (for the issuer and the relying party). The rulebook
// browser is the Ohvea explorer (web/explorer), not part of this service.
package main

import (
	"context"
	"log"
	"net/http"
	"os"

	"github.com/fikua/fikua-ohvea/services/attestation-registry/data/attestations"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/catalogue"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/health"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/telemetry"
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
	shutdownTelemetry, telErr := telemetry.Setup(context.Background(), "fikua-lab-attestation-registry")
	if telErr != nil {
		log.Fatalf("telemetry: %v", telErr)
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()

	addr := listenAddr()

	cat, err := catalogue.LoadFS(attestations.FS, ".")
	if err != nil {
		log.Fatalf("loading attestation catalogue: %v", err)
	}

	mux := http.NewServeMux()
	httpapi.NewHandler(cat, web.OpenAPISpec).Routes(mux)

	log.Printf("fikua-lab-attestation-registry listening on %s (%d attestation definitions loaded)", addr, len(cat.All()))
	if err := http.ListenAndServe(addr, telemetry.HTTPHandler(httpapi.WithCORS(mux))); err != nil {
		log.Fatal(err)
	}
}
