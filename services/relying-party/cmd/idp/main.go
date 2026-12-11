// Command idp runs the Fikua Relying Party: the OID4VP Verifier and the
// OpenID Provider (OpenID Connect bridge) for the Fikua Lab EUDI Wallet
// ecosystem, from a single Go binary.
package main

import (
	"context"
	"log"
	"net/http"
	"os"

	cscclient "github.com/fikua/fikua-ohvea/pkg/cscclient"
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

// loadVerifier builds the OID4VP Verifier, or returns nil when no Fikua DSS
// is configured — in which case the /oid4vp/v1/* endpoints are simply not
// registered (see httpapi.Handler.Routes).
//
// Nil rather than a local-key fallback because there is no useful degraded
// mode here: a Request Object signed by a self-signed local key is one no
// wallet will act on, so the endpoints would exist only to fail at the last
// step of a flow a human already started. Not registering them at all makes
// the misconfiguration a 404 at the first call instead. Once the DSS *is*
// configured, every failure below is fatal — a Verifier that cannot reach
// its signing credential at boot will not acquire one later.
func loadVerifier(cfg config.Config, sessions *session.Store) (*verifier.Service, error) {
	if cfg.DSSURL == "" {
		log.Printf("no FIKUA_DSS_URL configured — OID4VP Verifier endpoints (%s/*) are disabled", verifier.APIPrefix)
		return nil, nil
	}

	log.Printf("OID4VP Request Objects signed via Fikua DSS at %s (credential=%s)", cfg.DSSURL, cfg.DSSVerifierCredentialID)
	client := cscclient.New(cscclient.Config{
		BaseURL:            cfg.DSSURL,
		ClientID:           cfg.DSSClientID,
		ClientSecret:       cfg.DSSClientSecret,
		CredentialID:       cfg.DSSVerifierCredentialID,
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
	signingKey, err := fikuacrypto.NewRequestSigningKey(signer, [][]byte{leafDER})
	if err != nil {
		return nil, err
	}
	log.Printf("OID4VP Verifier ready (request signing kid=%s)", signingKey.KID())

	return verifier.NewService(cfg.VerifierBaseURL, signingKey, sessions, ""), nil
}
