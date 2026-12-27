// Command issuer runs the Fikua Ohvea Issuer: an OID4VCI credential issuer
// with its own OAuth 2.0 Authorization Server in-process. It serves its JSON
// API and the identification page of its authorization flow. The issuer
// portal is a separate frontend (web/issuer-portal).
package main

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/exaring/otelpgx"
	"github.com/jackc/pgx/v5"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/internal/accesscert"
	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/internal/platform/operatorauth"
	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/internal/registration"
	"github.com/fikua/fikua-ohvea/internal/sign"
	"github.com/fikua/fikua-ohvea/internal/trust"
	cscclient "github.com/fikua/fikua-ohvea/pkg/cscclient"
	"github.com/fikua/fikua-ohvea/services/issuer/db"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/accesstoken"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/authserver"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/config"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/credentialconfig"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/disclosure"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/issuance"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/operatorsession"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/pidlogin"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/residents"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
	"github.com/fikua/fikua-ohvea/services/issuer/web"
)

func main() {
	if health.IsHealthcheck() {
		os.Exit(health.Probe(config.ListenAddr()))
	}
	shutdownTelemetry, telErr := telemetry.Setup(context.Background(), "fikua-ohvea-issuer")
	if telErr != nil {
		telemetry.Fatal("telemetry setup failed", "startup.telemetry", telErr)
	}
	defer func() { _ = shutdownTelemetry(context.Background()) }()

	cfg := config.Load()

	registry := registryclient.New(cfg.AttestationRegistryURL)
	cache := registryclient.NewCache(registry)
	// Blocking on boot is intentional: without a scheme catalogue this
	// issuer has nothing to serve, so a registry outage at startup should
	// fail loudly rather than come up empty. Once running, background
	// refreshes are best-effort (see Cache.Start).
	if err := cache.Start(context.Background(), cfg.RegistryRefreshInterval); err != nil {
		telemetry.Fatal("attestation catalogue not loaded", "startup.registry", err)
	}

	foundSchemes := 0
	for _, schemeID := range cfg.IssuableSchemes {
		if _, ok := cache.Get(schemeID); ok {
			foundSchemes++
		} else {
			slog.Warn("issuable scheme not in the attestation registry", "scheme", schemeID)
		}
	}

	issuerKey, err := loadSigningKey(cfg)
	if err != nil {
		telemetry.Fatal("signing key not loaded", errSigningKey, err)
	}
	slog.Info("signing key loaded", "kid", issuerKey.KID())

	issuances, err := loadIssuanceStore(cfg)
	if err != nil {
		telemetry.Fatal("issuance store not ready", "startup.database", err)
	}

	go issuance.PurgeLoop(context.Background(), issuances)

	// The OAuth 2.0 Authorization Server runs in this process, so access
	// tokens are verified against its public key and revocation denylist
	// directly — see internal/accesstoken.
	asKey, err := fikuacrypto.LoadAuthServerKey(cfg.CertsDir)
	if err != nil {
		telemetry.Fatal("authorization server key not loaded", "startup.as_key", err)
	}
	slog.Info("authorization server key loaded", "kid", asKey.KID())

	walletProviders, err := trust.New(trust.Config{
		ListSignerFile:    cfg.ListSignerFile,
		TestProvidersFile: cfg.TestWalletProvidersFile,
	})
	if err != nil {
		telemetry.Fatal("trusted lists not ready", "startup.trust", err)
	}
	if n := walletProviders.TestProviders(); n > 0 {
		slog.Warn("test wallet providers are accepted besides the trusted list", "count", n, "file", cfg.TestWalletProvidersFile)
	}
	keyLevel := cfg.KeyLevel
	if keyLevel == noKeyAttestation {
		slog.Warn("keys without a key attestation are accepted")
		keyLevel = walletunit.LevelsFrom("iso_18045_basic")[0] // of a KA that comes all the same
	}
	wallets, err := walletunit.NewChecker(walletProviders, cfg.WalletProvidersListURL, keyLevel, nil)
	if err != nil {
		telemetry.Fatal("FIKUA_KEY_LEVEL not valid", "startup.key_level", err)
	}

	// The issuer is its own authorization server: `iss` and `aud` of the
	// access tokens are both its base URL.
	minter := oauth2.NewMinter(asKey, cfg.BaseURL, cfg.BaseURL)
	records := issuance.NewAuthServerRecords(issuances)
	authServer := authserver.NewService(cfg.BaseURL, authserver.NewStore(), records, minter, wallets.CheckInstance)

	asKeys := jwk.NewSet()
	if err := asKeys.AddKey(asKey.PublicJWK()); err != nil {
		telemetry.Fatal("authorization server key set not built", "startup.as_key", err)
	}
	tokens := accesstoken.New(cfg.BaseURL, cfg.BaseURL, asKeys, authServer)

	sessions := session.NewStore()
	catalogue := credentialconfig.NewCatalogue(cache, cfg.IssuableSchemes)
	credentials := issuance.Credentials{Catalogue: catalogue, Issuer: issuerIdentity(issuerKey), BySchemes: loadSchemeSigners(cfg)}
	if cfg.KeyLevel != noKeyAttestation {
		credentials.Keys = wallets
	}
	issuanceService := issuance.NewService(cfg.BaseURL, issuerKey, sessions, issuances, issuances.(issuance.StatusListStore), tokens, credentials)
	go issuanceService.WatchWallets(context.Background(), wallets.CheckStatus)

	mux := http.NewServeMux()
	api := httpapi.NewHandler(cfg.BaseURL, cache, cfg.IssuableSchemes, issuerKey, issuanceService, authServer, asKey, web.OpenAPISpec)
	api.AllowOwnRevocation(records)
	api.Identification(identifyByPID(cfg), cfg.SelfDeclared)
	policies, err := disclosure.Load(cfg.DisclosurePoliciesFile, cfg.BaseURL)
	if err != nil {
		telemetry.Fatal("disclosure policies not loaded", "startup.disclosure_policies", err)
	}
	api.Inform(func(ctx context.Context) ([]string, error) {
		return walletProviders.Names(ctx, cfg.WalletProvidersListURL)
	}, policies)
	identify(api, cfg)
	portalOrigin := protectOperatorRoutes(api, mux, cfg)
	api.Routes(mux)

	slog.Info("listening", "addr", cfg.Addr, "schemes.issuable", len(cfg.IssuableSchemes), "schemes.found", foundSchemes, "schemes.catalogue", len(cache.All()))
	if err := http.ListenAndServe(cfg.Addr, telemetry.HTTPHandler(httpapi.WithCORS(mux, portalOrigin))); err != nil {
		telemetry.Fatal("server stopped", "server.stopped", err)
	}
}

// identifyByPID is how a person gets their padró: with the PID, from the
// register of residents.
func identifyByPID(cfg config.Config) map[string]httpapi.ByPID {
	if cfg.SelfDeclared {
		slog.Warn("a person can write the data of a credential, and nobody checks it")
	}
	if cfg.PIDLoginClientID == "" {
		return nil
	}
	register, err := residents.Load(cfg.ResidentsFile)
	if err != nil {
		telemetry.Fatal("register of residents not loaded", "startup.residents", err)
	}
	return map[string]httpapi.ByPID{padroScheme: {Register: register, Wallets: cfg.PIDLoginWallets, Login: pidlogin.New(pidlogin.Config{
		Issuer: cfg.PIDLoginIssuer, ClientID: cfg.PIDLoginClientID, Scope: cfg.PIDLoginScope,
		CallbackURL: cfg.BaseURL + httpapi.PIDCallbackPath, HTTPClient: telemetry.HTTPClient(10 * time.Second),
	})}}
}

// padroScheme is the scheme whose data comes from the register of residents.
const padroScheme = "urn:fikua:padro:barcelona:1"

// identify gives the issuer its access certificate, when there is one, and the
// registration certificates of its services.
func identify(api *httpapi.Handler, cfg config.Config) {
	var access *accesscert.Key
	if accesscert.Exists(cfg.CertsDir) {
		key, err := accesscert.Load(cfg.CertsDir, cfg.BaseURL)
		if err != nil {
			telemetry.Fatal("access certificate not loaded", "startup.access_certificate", err)
		}
		slog.Info("access certificate loaded", "kid", key.KID())
		access = key
	} else {
		slog.Warn("no access certificate: the metadata is not signed", "file", accesscert.KeyFile)
	}
	client := telemetry.HTTPClient(10 * time.Second)
	var sources []*registration.Source
	for _, r := range cfg.Registrations {
		identifier, service, ok := strings.Cut(r, "/")
		if !ok {
			telemetry.Fatal("FIKUA_REGISTRATIONS entries are <identifier>/<service>", "startup.registrations", nil)
		}
		sources = append(sources, registration.NewSource(client, cfg.RegistrarURL, identifier, service, ""))
	}
	api.Identify(access, sources...)
}

// protectOperatorRoutes opens the operator routes to the operators'
// identity provider, and to the portal's sessions when its backend is
// configured; it returns the portal's origin then. Without an identity
// provider the routes stay closed.
func protectOperatorRoutes(api *httpapi.Handler, mux *http.ServeMux, cfg config.Config) string {
	ops := cfg.Operators
	if err := ops.Validate(); err != nil {
		telemetry.Fatal("operator sessions not configured", errOperatorSessions, err)
	}
	if ops.Issuer == "" {
		slog.Warn("no operator identity provider: the operator routes refuse every request")
		return ""
	}
	client := telemetry.HTTPClient(10 * time.Second)
	guard := operatorauth.New(operatorauth.Config{
		Issuer: ops.Issuer, Audience: ops.Audience, Group: ops.Group, JWKSURL: ops.JWKSURL, HTTPClient: client,
	})
	slog.Info("operator routes protected", "issuer", ops.Issuer, "audience", ops.Audience, "group", ops.Group)
	if !ops.Sessions() {
		api.ProtectOperatorRoutes(guard.Wrap)
		return ""
	}
	key, err := base64.StdEncoding.DecodeString(ops.SessionKey)
	if err != nil {
		telemetry.Fatal("operator session key not readable", errOperatorSessions, err)
	}
	sessions, err := operatorsession.New(operatorsession.Config{
		Issuer:       ops.Issuer,
		TokenURL:     ops.TokenURL,
		ClientID:     ops.ClientID,
		ClientSecret: ops.ClientSecret,
		CallbackURL:  cfg.BaseURL + "/operator/callback",
		PortalURL:    ops.PortalURL,
		Key:          key,
		HTTPClient:   client,
	}, guard)
	if err != nil {
		telemetry.Fatal("operator sessions not configured", errOperatorSessions, err)
	}
	api.ProtectOperatorRoutes(sessions.Wrap)
	sessions.Routes(mux)
	slog.Info("operator sessions on", "portal", sessions.PortalOrigin())
	return sessions.PortalOrigin()
}

// noKeyAttestation is the FIKUA_KEY_LEVEL that accepts any key.
const noKeyAttestation = "none"

// errOperatorSessions is the error.type of an operator session
// configuration that stops the start.
const errOperatorSessions = "startup.operator_sessions"

// errSigningKey is the error.type of a signing key or certificate that
// stops the start.
const errSigningKey = "startup.signing_key"

// loadSigningKey builds the issuer's signing key: remotely via the Fikua
// DSS's CSC API when cfg.DSSURL is set (the default for every real
// deployment), or from PEM files at cfg.CertsDir otherwise. There is no
// ephemeral fallback — see fikuacrypto.LoadFromPEM's doc comment for why
// failing loudly here beats signing with a throwaway CA nobody trusts.
func loadSigningKey(cfg config.Config) (*fikuacrypto.SigningKey, error) {
	if cfg.DSSURL == "" {
		return fikuacrypto.LoadFromPEM(cfg.CertsDir)
	}

	return remoteKey(cscclient.Config{
		HTTPClient:         telemetry.HTTPClient(15 * time.Second),
		BaseURL:            cfg.DSSURL,
		ClientID:           cfg.DSSClientID,
		ClientSecret:       cfg.DSSClientSecret,
		CredentialID:       cfg.DSSCredentialID,
		CredentialPassword: cfg.DSSCredentialPassword,
	})
}

// remoteKey builds a signing key held by Fikua Sign (CSC v2.1 signHash).
func remoteKey(csc cscclient.Config) (*fikuacrypto.SigningKey, error) {
	slog.Info("signing through Fikua Sign", "credential.id", csc.CredentialID)
	client := cscclient.New(csc)
	signer, err := cscclient.NewSigner(context.Background(), client)
	if err != nil {
		return nil, err
	}
	leafDER, err := signer.LeafDER(context.Background())
	if err != nil {
		return nil, err
	}
	// Only the leaf goes into x5c — see LeafDER's doc comment.
	return fikuacrypto.NewRemote(signer, [][]byte{leafDER})
}

// loadIssuanceStore builds the issuance-record store: Postgres when
// cfg.DBURL is set (pinged and schema-applied before use, so a
// misconfigured or unreachable database fails loudly at boot rather than
// on the first request), or an in-memory fallback otherwise — fine for
// local development, but data is lost on every restart.
func loadIssuanceStore(cfg config.Config) (issuance.RecordStore, error) {
	if cfg.DBURL == "" {
		slog.Warn("no FIKUA_DB_URL: issuance records are kept in memory and lost on restart")
		return issuance.NewStore(), nil
	}

	connCfg, err := pgx.ParseConfig(cfg.DBURL)
	if err != nil {
		return nil, err
	}
	// Every query is a span with its statement and placeholders, never the
	// parameter values (OBS-11).
	connCfg.Tracer = otelpgx.NewTracer()
	sqlDB := stdlib.OpenDB(*connCfg)
	if err := sqlDB.PingContext(context.Background()); err != nil {
		return nil, err
	}
	if _, err := sqlDB.ExecContext(context.Background(), db.Schema); err != nil {
		return nil, err
	}
	slog.Info("issuance records kept in PostgreSQL")
	return issuance.NewPostgresStore(sqlDB), nil
}

// issuerIdentity reads issuing_authority and issuing_country from the
// subject of the issuer's signing certificate (O and C): the credential
// names the organization that signs it.
func issuerIdentity(key *fikuacrypto.SigningKey) claimset.Issuer {
	chain := key.X5CChain()
	if len(chain) == 0 {
		telemetry.Fatal("signing key has no certificate: issuing_authority and issuing_country come from it", errSigningKey, nil)
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		telemetry.Fatal("signing certificate not parsed", errSigningKey, err)
	}
	if len(leaf.Subject.Organization) == 0 || len(leaf.Subject.Country) == 0 {
		telemetry.Fatal("signing certificate has no O or C in its subject", errSigningKey, nil)
	}
	iss := claimset.Issuer{Authority: leaf.Subject.Organization[0], Country: leaf.Subject.Country[0], RegistrationID: sign.OrganizationIdentifier(leaf)}
	slog.Info("issuer identity from the signing certificate", "issuing_authority", iss.Authority, "issuing_country", iss.Country)
	return iss
}

// loadSchemeSigners builds the signer of each scheme that has its own
// Fikua Sign credential (FIKUA_SIGNERS). A wrong configuration stops the
// issuer: signing a scheme with the wrong seal is worse than not starting.
func loadSchemeSigners(cfg config.Config) map[string]issuance.Signer {
	if err := cfg.ValidateSigners(); err != nil {
		telemetry.Fatal("server stopped", "server.stopped", err)
	}
	out := make(map[string]issuance.Signer, len(cfg.SchemeSigners))
	for _, s := range cfg.SchemeSigners {
		key, err := remoteKey(cscclient.Config{
			HTTPClient:         telemetry.HTTPClient(15 * time.Second),
			BaseURL:            cfg.DSSURL,
			ClientID:           s.ClientID,
			ClientSecret:       s.ClientSecret,
			CredentialID:       s.CredentialID,
			CredentialPassword: s.CredentialPassword,
		})
		if err != nil {
			telemetry.Fatal("scheme signer not loaded", errSigningKey, fmt.Errorf("%s (%s): %w", s.Name, s.SchemeID, err))
		}
		out[s.SchemeID] = issuance.Signer{Key: key, Issuer: issuerIdentity(key)}
		slog.Info("scheme signer loaded", "scheme", s.SchemeID, "signer", s.Name, "kid", key.KID())
	}
	return out
}
