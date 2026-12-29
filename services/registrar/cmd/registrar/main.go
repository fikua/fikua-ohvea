// Command registrar is the simulated registrar of wallet-relying parties of
// Fikua Ohvea: it publishes the register with the read API of TS5 1.6.1.
package main

import (
	"context"
	"crypto/x509"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/internal/platform/httpserver"
	"github.com/fikua/fikua-ohvea/internal/platform/operatorauth"
	"github.com/fikua/fikua-ohvea/internal/platform/settings"
	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/internal/sign"
	"github.com/fikua/fikua-ohvea/pkg/cscclient"
	"github.com/fikua/fikua-ohvea/services/registrar/data"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/changes"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/config"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/regcert"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
)

func main() {
	if health.IsHealthcheck() {
		addr := os.Getenv("ADDR")
		if addr == "" {
			addr = ":8080"
		}
		os.Exit(health.Probe(addr))
	}
	if err := run(); err != nil {
		slog.Error("registrar stopped", telemetry.ErrorAttrs("server.stopped", err)...)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	shutdownTelemetry, err := telemetry.Setup(ctx, "fikua-ohvea-registrar")
	if err != nil {
		return err
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()

	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	reg, err := register.Load(data.Register, cfg.BaseURL)
	if err != nil {
		return err
	}
	seal, err := loadSeal(ctx, cfg.Sign, reg.Registrar)
	if err != nil {
		return err
	}
	provider, err := loadSeal(ctx, cfg.Certificates, reg.CertificateProvider)
	if err != nil {
		return err
	}
	store, ledger, err := openChanges(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	guard := operatorauth.Closed
	if cfg.Operators.Issuer != "" {
		cfg.Operators.HTTPClient = telemetry.HTTPClient(10 * time.Second)
		guard = operatorauth.New(cfg.Operators).Wrap
	}

	handler, err := service(ctx, cfg, reg, seal, provider, store, ledger, guard)
	if err != nil {
		return err
	}
	slog.Info("registrar listening", "addr", cfg.Addr, "base_url", cfg.BaseURL)
	return httpserver.Run(ctx, cfg.Addr, handler)
}

// service is the API over reg and the changes of store.
func service(ctx context.Context, cfg config.Config, reg *register.Register, seal, provider *sign.Seal, store changes.Store, ledger regcert.Ledger, guard func(http.HandlerFunc) http.HandlerFunc) (http.Handler, error) {
	live, mux := register.NewLive(reg), http.NewServeMux()
	api := httpapi.New(live, seal, telemetry.NewOperations(), cfg.BaseURL, cfg.InfoURL, time.Now).WithCertificates(provider, ledger)
	api.Routes(mux, health.Handler("", nil))
	desk, err := changes.Open(ctx, store, live, time.Now, api.Certify)
	if err != nil {
		return nil, err
	}
	httpapi.NewDesk(desk, time.Now).Routes(mux, guard)
	slog.Info("register ready", "relying_parties", live.Now().Len())
	return httpapi.WithCORS(mux), nil
}

// openChanges opens the log of changes and the indexes of the certificates: in
// PostgreSQL, or in memory in a local run.
func openChanges(ctx context.Context, url string) (changes.Store, regcert.Ledger, error) {
	if url == "" {
		slog.Warn("no REGISTRAR_DB_URL: the changes of the register are lost on restart; never use this outside a local run")
		return &changes.Memory{}, &regcert.Memory{}, nil
	}
	pg, err := changes.OpenPostgres(ctx, url)
	return pg, pg, err
}

// loadSeal gets the seal of r from Fikua Sign, or a throw-away one
// in a local run.
func loadSeal(ctx context.Context, cfg settings.Sign, r register.Registrar) (*sign.Seal, error) {
	if cfg.UsesDevSigner() {
		slog.Warn("REGISTRAR_DEV_SIGNER=1: the answers are signed with a throw-away key; never use this outside a local run")
		return sign.NewDev(r.Name, r.Identifier)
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
	return sign.NewSeal(signer, certificate, r.Name, r.Identifier)
}
