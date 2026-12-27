// Command trust-lists is the simulated scheme operator of Fikua Ohvea: it
// builds, signs and publishes the Lists of Trusted Entities (ETSI TS 119 602).
package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/internal/platform/httpserver"
	"github.com/fikua/fikua-ohvea/internal/platform/settings"
	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/pkg/cscclient"
	"github.com/fikua/fikua-ohvea/services/trust-lists/data"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/build"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/config"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/issuer"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/sign"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/store"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/tl"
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
		slog.Error("trust-lists stopped", telemetry.ErrorAttrs("server.stopped", err)...)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	shutdownTelemetry, err := telemetry.Setup(ctx, "fikua-ohvea-trust-lists")
	if err != nil {
		return err
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()

	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	catalog, err := build.LoadYAML(data.FS, data.ListsFile)
	if err != nil {
		return err
	}

	var signer sign.Signer
	if cfg.UsesDevSigner() {
		slog.Warn("TRUST_LISTS_DEV_SIGNER=1: the lists are signed with a throw-away key; never use this outside a local run")
		dev, err := sign.NewDev(catalog.Operator.Territory, catalog.Operator.Name)
		if err != nil {
			return err
		}
		signer = dev
		catalog.Operator.Signer = dev.Certificate
	} else {
		signer = sign.CSC{Client: cfg.Client()}
	}

	builder, err := build.New(cfg.BaseURL, catalog.Operator, catalog.Lists)
	if err != nil {
		return err
	}

	var st store.Store = store.NewMemory()
	if cfg.DatabaseURL != "" {
		pg, err := store.OpenPostgres(ctx, cfg.DatabaseURL)
		if err != nil {
			return err
		}
		defer pg.Close()
		st = pg
	} else {
		slog.Warn("DATABASE_URL is empty: the issued versions are kept in memory and lost on exit")
	}

	iss := &issuer.Issuer{Builder: builder, Store: st, Signer: signer}
	if err := iss.LogOnce(ctx); err != nil {
		slog.Warn("the first pass failed; the lists already issued are still served", "retry_in", issuer.RetryAfterFailure.String())
	}
	go iss.Run(ctx, cfg.Interval)

	handler := httpapi.New(builder, st, cfg.InfoURL)
	if catalog.National != nil && cfg.National != nil {
		publisher, err := nationalLists(ctx, cfg, catalog, st)
		if err != nil {
			return err
		}
		handler.WithTrustedLists(publisher.Names())
		go publisher.Run(ctx, cfg.Interval)
	} else {
		slog.Warn("no seal of the national scheme operator (TL_DSS_*): the trusted list of qualified providers is not published")
	}

	mux := http.NewServeMux()
	handler.Routes(mux, health.Handler("", map[string]health.Check{"store:connection": st.Ping}))
	slog.Info("trust-lists listening", "addr", cfg.Addr, "base_url", cfg.BaseURL, "lists", len(builder.Lists()))
	return httpserver.Run(ctx, cfg.Addr, httpapi.WithCORS(mux))
}

// nationalLists builds the publisher of the national trusted list and of the
// List of the Lists.
func nationalLists(ctx context.Context, cfg config.Config, catalog build.Catalog, st store.Store) (*tl.Publisher, error) {
	european, err := listSigner(ctx, cfg.Sign, catalog.Operator)
	if err != nil {
		return nil, fmt.Errorf("signer of the List of the Lists: %w", err)
	}
	national, err := listSigner(ctx, *cfg.National, catalog.National.Operator)
	if err != nil {
		return nil, fmt.Errorf("signer of the national list: %w", err)
	}
	p := &tl.Publisher{
		BaseURL: cfg.BaseURL, Store: st, European: catalog.Operator, National: *catalog.National,
		EuropeanSigner: european, NationalSigner: national,
	}
	return p, p.Validate()
}

// listSigner is the key of a scheme operator, for a signature that this service
// builds itself: Fikua Sign only signs the hash.
func listSigner(ctx context.Context, cfg settings.Sign, operator model.SchemeOperator) (tl.Signer, error) {
	if cfg.UsesDevSigner() {
		dev, err := sign.NewDev(operator.Territory, operator.Name)
		if err != nil {
			return tl.Signer{}, err
		}
		return tl.Signer{Key: dev.Key, Certificate: dev.Certificate}, nil
	}
	signer, err := cscclient.NewSigner(ctx, cfg.Client())
	if err != nil {
		return tl.Signer{}, err
	}
	der, err := signer.LeafDER(ctx)
	if err != nil {
		return tl.Signer{}, err
	}
	cert, err := x509.ParseCertificate(der)
	return tl.Signer{Key: signer, Certificate: cert}, err
}
