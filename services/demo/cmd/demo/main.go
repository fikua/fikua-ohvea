// Command demo is the backend of the Ohvea demo portal (ohvea-demo.fikua.com):
// the use cases of the EUDI Wallet, each with its own sign-in against the
// realm ohvea.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/internal/platform/jwks"
	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/services/demo/internal/config"
	"github.com/fikua/fikua-ohvea/services/demo/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/demo/internal/pidaccess"
	"github.com/fikua/fikua-ohvea/services/demo/internal/usecase"
)

func main() {
	if health.IsHealthcheck() {
		os.Exit(health.Probe(config.ListenAddr()))
	}
	shutdownTelemetry, err := telemetry.Setup(context.Background(), "fikua-ohvea-demo")
	if err != nil {
		telemetry.Fatal("telemetry setup failed", "startup.telemetry", err)
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()

	cfg, err := config.Load()
	if err != nil {
		telemetry.Fatal("configuration not valid", "startup.config", err)
	}
	client := telemetry.HTTPClient(10 * time.Second)
	env := usecase.Env{Config: cfg, Keys: jwks.New(cfg.OIDC.JWKSURL, client), HTTPClient: client}

	// The use cases, in the order of the portal. A new case is one more line.
	pid, err := pidaccess.New(env)
	if err != nil {
		telemetry.Fatal("use case not built", "startup.use_case", err)
	}
	cases := []usecase.Case{pid}

	slog.Info("listening", "addr", cfg.Addr, "front", cfg.FrontURL, "cases", len(cases))
	if err := http.ListenAndServe(cfg.Addr, telemetry.HTTPHandler(httpapi.Handler(cfg.FrontURL, cases...))); err != nil {
		telemetry.Fatal("server stopped", "server.stopped", err)
	}
}
