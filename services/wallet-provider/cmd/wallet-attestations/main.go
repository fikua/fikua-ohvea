// Command wallet-attestations runs Fikua Lab's ARF Wallet Provider role:
// the accounts, keys, attestations and revocation of its wallet units.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/internal/platform/operatorauth"
	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	cscclient "github.com/fikua/fikua-ohvea/pkg/cscclient"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/config"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/units"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/walletprovider"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/wscd"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/wscd/token"
)

func main() {
	if health.IsHealthcheck() {
		os.Exit(health.Probe(config.ListenAddr()))
	}
	shutdownTelemetry, telErr := telemetry.Setup(context.Background(), "fikua-ohvea-wallet-provider")
	if telErr != nil {
		telemetry.Fatal("telemetry setup failed", "startup.telemetry", telErr)
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()

	cfg, err := config.Load()
	if err != nil {
		telemetry.Fatal("configuration not valid", "startup.config", err)
	}

	signingKey, err := loadSigningKey(cfg)
	if err != nil {
		telemetry.Fatal("wallet attestation signing key not loaded", "startup.signing_key", err)
	}
	slog.Info("wallet attestation signing key loaded", "kid", signingKey.KID())

	store, checks, err := openStore(context.Background(), cfg.DatabaseURL)
	if err != nil {
		telemetry.Fatal("wallet units not available", "startup.database", err)
	}
	device, err := openDevice(cfg)
	if err != nil {
		telemetry.Fatal("key storage not opened", "startup.wscd", err)
	}
	service, err := walletprovider.NewService(serviceConfig(cfg), signingKey, store, device)
	if err != nil {
		telemetry.Fatal("wallet provider not started", "startup.service", err)
	}
	handler := start(context.Background(), cfg, service, checks)
	slog.Info("listening", "addr", cfg.Addr, "iss", cfg.BaseURL, "wallet", cfg.WalletURL)
	if err := http.ListenAndServe(cfg.Addr, handler); err != nil {
		telemetry.Fatal("server stopped", "server.stopped", err)
	}
}

// start begins the work in the background, until ctx ends, and returns the API.
func start(ctx context.Context, cfg config.Config, service *walletprovider.Service, checks map[string]health.Check) http.Handler {
	go reclaim(ctx, service)
	guard := operatorauth.Closed
	if cfg.Operators.Issuer != "" {
		cfg.Operators.HTTPClient = telemetry.HTTPClient(10 * time.Second)
		guard = operatorauth.New(cfg.Operators).Wrap
	}
	mux := http.NewServeMux()
	httpapi.NewHandler(service, guard, checks).Routes(mux)
	return telemetry.HTTPHandler(httpapi.WithCORS(mux, cfg.WalletURL))
}

func serviceConfig(cfg config.Config) walletprovider.Config {
	return walletprovider.Config{
		BaseURL: cfg.BaseURL, WalletURL: cfg.WalletURL, WalletName: cfg.WalletName, RefusedVersions: cfg.RefusedVersions,
		MaxKeys: cfg.MaxKeys, MaxNewUnits: cfg.MaxNewUnits, MaxNetworkKeys: cfg.MaxNetworkKeys, Secret: cfg.WSCDPin,
	}
}

// reclaim takes back the room of the wallets that nobody opens, now and every six hours.
func reclaim(ctx context.Context, service *walletprovider.Service) {
	for {
		if n, err := service.Reclaim(ctx); err != nil {
			slog.Error("the keys of unused wallets are not reclaimed", telemetry.ErrorAttrs("wscd.reclaim", err)...)
		} else if n > 0 {
			slog.Info("keys of unused wallets destroyed", "keys", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(6 * time.Hour):
		}
	}
}

func openStore(ctx context.Context, url string) (units.Store, map[string]health.Check, error) {
	if url == "" {
		slog.Warn("no WALLET_PROVIDER_DB_URL: the wallet units are lost on restart")
		return units.NewMemory(), nil, nil
	}
	store, err := units.OpenPostgres(ctx, url)
	if err != nil {
		return nil, nil, err
	}
	return store, map[string]health.Check{"postgres:connection": store.Ping}, nil
}

// loadSigningKey builds the WIA signing key via the Fikua DSS's CSC API.
// There is no local-PEM fallback and no ephemeral key: see
// walletprovider.SigningKey's doc comment for why a WIA specifically
// needs a DSS-backed, eIDAS-relevant certificate rather than a
// throwaway key nobody trusts. A misconfigured or unreachable DSS fails
// this service at boot.
func loadSigningKey(cfg config.Config) (*walletprovider.SigningKey, error) {
	slog.Info("signing through Fikua Sign", "credential.id", cfg.DSSWalletProviderCredentialID)
	client := cscclient.New(cscclient.Config{
		HTTPClient:         telemetry.HTTPClient(15 * time.Second),
		BaseURL:            cfg.DSSURL,
		ClientID:           cfg.DSSClientID,
		ClientSecret:       cfg.DSSClientSecret,
		CredentialID:       cfg.DSSWalletProviderCredentialID,
		CredentialPassword: cfg.DSSCredentialPassword,
	})
	signer, err := cscclient.NewSigner(context.Background(), client)
	if err != nil {
		return nil, err
	}
	leafDER, err := signer.LeafDER(context.Background())
	if err != nil {
		return nil, err
	}
	// Only the leaf goes into x5c — see cscclient.Signer.LeafDER.
	return walletprovider.NewSigningKey(signer, [][]byte{leafDER})
}

// openDevice opens the token with the credential keys. Without a PIN (only a local
// run, see config.Load) they are in memory.
func openDevice(cfg config.Config) (wscd.Device, error) {
	if cfg.WSCDPin == "" {
		slog.Warn("the credential keys are in memory: they are lost on restart")
		return wscd.NewSoftware()
	}
	return token.Open(cfg.WSCDLibrary, cfg.WSCDLabel, cfg.WSCDPin)
}
