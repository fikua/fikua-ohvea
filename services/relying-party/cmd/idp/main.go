// Command idp runs the Fikua Relying Party: the OID4VP Verifier and the
// OpenID Provider (OpenID Connect bridge) for the Fikua Lab EUDI Wallet
// ecosystem, from a single Go binary.
package main

import (
	"context"
	"log"
	"net/http"
	"os"

	"github.com/fikua/fikua-ohvea/services/relying-party/internal/config"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/relying-party/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/health"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oidcserver"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/telemetry"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
)

func main() {
	if health.IsHealthcheck() {
		os.Exit(health.Probe(config.ListenAddr()))
	}
	shutdownTelemetry, telErr := telemetry.Setup(context.Background(), "fikua-lab-idp")
	if telErr != nil {
		log.Fatalf("telemetry: %v", telErr)
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()

	cfg := config.Load()

	signingKey, err := fikuacrypto.LoadFromPEM(cfg.CertsDir)
	if err != nil {
		log.Fatalf("loading OpenID Provider signing key: %v", err)
	}
	log.Printf("OpenID Provider signing key loaded (kid=%s)", signingKey.KID())

	sessions := session.NewStore()

	verifierService, err := loadVerifier(cfg, sessions)
	if err != nil {
		log.Fatalf("loading OID4VP Verifier: %v", err)
	}

	oidcBridge, err := oidcserver.New(cfg.OIDCClientsPath, signingKey, verifierService, cfg.BaseURL)
	if err != nil {
		log.Fatalf("loading OpenID Connect bridge: %v", err)
	}

	mux := http.NewServeMux()
	httpapi.NewHandler(verifierService).Routes(mux)
	if oidcBridge != nil {
		log.Printf("OpenID Connect bridge ready at %s (clients: %s)", oidcserver.BasePath, cfg.OIDCClientsPath)
		mux.HandleFunc("GET "+oidcserver.LoginPath, oidcBridge.Login.ServeHTTP)
		mux.HandleFunc("GET "+oidcserver.LoginPath+"/poll", oidcBridge.Login.PollHandler)
		mux.Handle(oidcserver.BasePath+"/", http.StripPrefix(oidcserver.BasePath, oidcBridge.Provider))
	}

	log.Printf("fikua-lab-idp listening on %s", cfg.Addr)
	if err := http.ListenAndServe(cfg.Addr, telemetry.HTTPHandler(httpapi.WithCORS(mux))); err != nil {
		log.Fatal(err)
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
		log.Printf("no %s in %s — OID4VP Verifier endpoints (%s/*) are disabled", fikuacrypto.AccessKeyFile, cfg.CertsDir, verifier.APIPrefix)
		return nil, nil
	}

	signingKey, err := fikuacrypto.LoadAccessCertificate(cfg.CertsDir, cfg.VerifierBaseURL)
	if err != nil {
		return nil, err
	}
	log.Printf("OID4VP Verifier ready (access certificate loaded, request signing kid=%s)", signingKey.KID())

	return verifier.NewService(cfg.VerifierBaseURL, signingKey, sessions, ""), nil
}
