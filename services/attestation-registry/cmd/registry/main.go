// Command registry runs the Fikua Attestation Registry: a self-contained
// service exposing the ARF 3.0 / ETSI TS 119 472 Catalogue of Attestations
// over a JSON API (for fikua-issuer and fikua-verifier) and a human-readable
// rulebook browser.
package main

import (
	"context"
	"io/fs"
	"log"
	"net/http"
	"os"

	"github.com/fikua/fikua-ohvea/services/attestation-registry/data/attestations"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/catalogue"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/health"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/telemetry"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/webui"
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
	// Set when this service is reached through a reverse-proxying Worker
	// under a path prefix (e.g. "/attestation-registry" for
	// lab.fikua.com/attestation-registry/) so its own HTML/redirects point
	// back through that prefix. Empty for local dev / direct access.
	basePath := os.Getenv("BASE_PATH")

	cat, err := catalogue.LoadFS(attestations.FS, ".")
	if err != nil {
		log.Fatalf("loading attestation catalogue: %v", err)
	}

	tmplFS, err := fs.Sub(web.TemplatesFS, "templates")
	if err != nil {
		log.Fatalf("templates: %v", err)
	}
	staticFS, err := fs.Sub(web.StaticFS, "static")
	if err != nil {
		log.Fatalf("static assets: %v", err)
	}
	ui, err := webui.NewHandler(cat, tmplFS, staticFS, basePath)
	if err != nil {
		log.Fatalf("building web UI: %v", err)
	}

	mux := http.NewServeMux()
	httpapi.NewHandler(cat, web.OpenAPISpec, basePath).Routes(mux)
	ui.Routes(mux)

	log.Printf("fikua-lab-attestation-registry listening on %s (%d attestation definitions loaded)", addr, len(cat.All()))
	if err := http.ListenAndServe(addr, telemetry.HTTPHandler(mux)); err != nil {
		log.Fatal(err)
	}
}
