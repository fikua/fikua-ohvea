// Command idp runs the Fikua Relying Party: the OID4VP Verifier and the
// OpenID Provider (OpenID Connect bridge) for the Fikua Lab EUDI Wallet
// ecosystem, from a single Go binary.
package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"

	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/config"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/relying-party/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oidcserver"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/trust"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
	"github.com/fikua/fikua-ohvea/services/relying-party/web"
)

func main() {
	if health.IsHealthcheck() {
		os.Exit(health.Probe(config.ListenAddr()))
	}
	shutdownTelemetry, telErr := telemetry.Setup(context.Background(), "fikua-ohvea-relying-party")
	if telErr != nil {
		telemetry.Fatal("telemetry setup failed", "startup.telemetry", telErr)
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()

	cfg := config.Load()

	signingKey, err := fikuacrypto.LoadFromPEM(cfg.CertsDir)
	if err != nil {
		telemetry.Fatal("OpenID Provider signing key not loaded", "startup.signing_key", err)
	}
	slog.Info("OpenID Provider signing key loaded", "kid", signingKey.KID())

	sessions := session.NewStore()

	verifierService, err := loadVerifier(cfg, sessions)
	if err != nil {
		telemetry.Fatal("verifier not loaded", "startup.verifier", err)
	}

	oidcBridge, err := oidcserver.New(cfg.OIDCClientsPath, signingKey, verifierService, cfg.BaseURL)
	if err != nil {
		telemetry.Fatal("OpenID Connect bridge not loaded", "startup.oidc", err)
	}

	mux := http.NewServeMux()
	httpapi.NewHandler(verifierService).Routes(mux)
	if oidcBridge != nil {
		slog.Info("OpenID Connect bridge ready", "path", oidcserver.BasePath, "wallet", cfg.WalletURL)
		mux.HandleFunc("GET "+oidcserver.LoginPath, oidcBridge.Login.WithWebWallet(cfg.WalletURL).ServeHTTP)
		mux.Handle("GET /static/", http.FileServerFS(web.Static))
		mux.Handle(oidcserver.BasePath+"/", http.StripPrefix(oidcserver.BasePath, oidcBridge.Provider))
	}

	slog.Info("listening", "addr", cfg.Addr)
	if err := http.ListenAndServe(cfg.Addr, telemetry.HTTPHandler(httpapi.WithCORS(mux))); err != nil {
		telemetry.Fatal("server stopped", "server.stopped", err)
	}
}

// loadVerifier builds the OID4VP Verifier, or returns nil when no access key
// (access-key.pem in the certificates directory) is present — in which case
// the /oid4vp/v1/* endpoints are simply not registered (see
// httpapi.Handler.Routes).
//
// Nil rather than a local-key fallback because there is no useful degraded
// mode here: a Request Object signed by a key without an access certificate
// is one no wallet will act on, so the endpoints would exist only to fail at
// the last step of a flow a human already started. Not registering them at
// all makes the misconfiguration a 404 at the first call instead. Once the
// key is present, every failure below is fatal — a key that does not match
// its certificate, or a certificate that does not cover the Verifier's host,
// will not fix itself later.
func loadVerifier(cfg config.Config, sessions *session.Store) (*verifier.Service, error) {
	if !fikuacrypto.AccessKeyExists(cfg.CertsDir) {
		slog.Warn("no access key: the verifier endpoints are disabled", "file", fikuacrypto.AccessKeyFile, "path", verifier.APIPrefix)
		return nil, nil
	}

	signingKey, err := fikuacrypto.LoadAccessCertificate(cfg.CertsDir, cfg.VerifierBaseURL)
	if err != nil {
		return nil, err
	}
	slog.Info("verifier ready", "kid", signingKey.KID())

	issuers, err := trust.New(trust.Config{
		RegistryURL:     cfg.RegistryURL,
		ListSignerFile:  cfg.ListSignerFile,
		TestIssuersFile: cfg.TestIssuersFile,
	})
	if err != nil {
		return nil, err
	}
	if n := issuers.TestIssuers(); n > 0 {
		slog.Warn("test issuers are accepted besides the trusted lists", "count", n, "file", cfg.TestIssuersFile)
	}

	return verifier.NewService(cfg.VerifierBaseURL, signingKey, sessions, "", issuers), nil
}
