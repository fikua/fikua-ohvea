// Command registrar is the simulated registrar of wallet-relying parties of
// Fikua Ohvea: it publishes the register with the read API of TS5 1.6.1.
package main

import (
	"context"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/pkg/cscclient"
	"github.com/fikua/fikua-ohvea/services/registrar/data"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/config"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/sign"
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
	seal, err := loadSeal(ctx, cfg, reg.Registrar)
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	httpapi.New(reg, seal, telemetry.NewOperations(), cfg.BaseURL, cfg.InfoURL, time.Now).Routes(mux, health.Handler("", nil))
	srv := &http.Server{Addr: cfg.Addr, Handler: telemetry.HTTPHandler(httpapi.WithCORS(mux)), ReadHeaderTimeout: 10 * time.Second}

	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	slog.Info("registrar listening", "addr", cfg.Addr, "base_url", cfg.BaseURL, "relying_parties", reg.Len())
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// loadSeal gets the seal of the registrar from Fikua Sign, or a throw-away one
// in a local run.
func loadSeal(ctx context.Context, cfg config.Config, r register.Registrar) (*sign.Seal, error) {
	if cfg.UsesDevSigner() {
		slog.Warn("REGISTRAR_DEV_SIGNER=1: the answers are signed with a throw-away key; never use this outside a local run")
		return sign.NewDev(r.Name, r.Identifier)
	}
	signer, err := cscclient.NewSigner(ctx, cscclient.New(cscclient.Config{
		HTTPClient:         telemetry.HTTPClient(15 * time.Second),
		BaseURL:            cfg.SignURL,
		ClientID:           cfg.SignClientID,
		ClientSecret:       cfg.SignClientSecret,
		CredentialID:       cfg.CredentialID,
		CredentialPassword: cfg.CredentialPassword,
	}))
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
