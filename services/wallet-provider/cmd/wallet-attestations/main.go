// Command wallet-attestations runs Fikua Lab's ARF Wallet Provider role:
// issuing Wallet Instance Attestations (WIA) for EUDI Wallet instances.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	cscclient "github.com/fikua/fikua-ohvea/pkg/cscclient"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/config"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/health"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/walletprovider"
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

	cfg := config.Load()

	signingKey, err := loadSigningKey(cfg)
	if err != nil {
		telemetry.Fatal("wallet attestation signing key not loaded", "startup.signing_key", err)
	}
	slog.Info("wallet attestation signing key loaded", "kid", signingKey.KID())

	service := walletprovider.NewService(cfg.BaseURL, signingKey, cfg.WIATTL)

	mux := http.NewServeMux()
	httpapi.NewHandler(service).Routes(mux)

	slog.Info("listening", "addr", cfg.Addr, "iss", cfg.BaseURL)
	if err := http.ListenAndServe(cfg.Addr, telemetry.HTTPHandler(httpapi.WithCORS(mux))); err != nil {
		telemetry.Fatal("server stopped", "server.stopped", err)
	}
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
