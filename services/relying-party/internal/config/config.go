// Package config loads this service's configuration from environment
// variables.
package config

import "os"

// Config holds the relying party's runtime configuration.
type Config struct {
	Addr string
	// BaseURL is this service's own externally-visible URL: the base of the
	// OpenID Provider's issuer identifier (BaseURL + /oidc/v1), and the
	// default of VerifierBaseURL.
	BaseURL string
	// CertsDir holds the service's key material: idp-key.pem, the EC P-256
	// key the OpenID Provider signs ID Tokens with (if missing, the service
	// fails to start, see internal/crypto.LoadFromPEM; there is no ephemeral
	// fallback), and access-key.pem + access-cert.pem, the key and chain of
	// the Verifier's wallet-relying-party access certificate (see
	// internal/accesscert.Load). Without access-key.pem the
	// OID4VP routes are not registered at all (see cmd/idp/main.go): there
	// is no ephemeral-key fallback.
	CertsDir string
	// VerifierBaseURL is the OID4VP Verifier's own identifier: the host
	// part becomes the `client_id` wallets check the Request Object's x5c
	// SAN against, and it prefixes the response_uri/request_uri wallets
	// call back on. Separate from BaseURL because the Verifier and the
	// OpenID Provider are two distinct roles that may sit on different
	// hostnames even while sharing this process — defaults to BaseURL when
	// unset.
	VerifierBaseURL string
	// OIDCClientsPath, if set, points at the YAML registry of classic web
	// Relying Parties (see internal/oidcclients) allowed to use this
	// OpenID Provider's OpenID Connect Core endpoints (internal/oidcserver). Empty means
	// that bridge is entirely disabled — no /oidc/v1/* routes registered
	// at all, matching the Verifier's own "absent config means absent feature"
	// stance. Requires the OID4VP Verifier (access-key.pem) to also be configured,
	// since every registered client's login method is presenting a
	// credential to it — see oidcserver.New's own check.
	OIDCClientsPath string
	// WalletURL is a web wallet that takes an OID4VP request on its own URL
	// (FIKUA_WALLET_URL, e.g. https://ohvea-wallet.fikua.com). The bridge's
	// login page links to it; empty: only the openid4vp:// link.
	WalletURL string
	// Registration is this service in the register of wallet-relying parties,
	// as <identifier>/<service> (FIKUA_REGISTRATION): the ones of its access
	// certificate. With it, every request names a registered intended use and
	// carries its certificate, and the API takes only the api_clients of
	// OIDCClientsPath. Empty: none of that, for local runs and the conformance
	// tests.
	Registration string
	// RegistrarURL is that register (FIKUA_REGISTRAR_URL).
	RegistrarURL string
	// RegistryURL is the catalogue of attestations: it names the trusted
	// list of every credential type (FIKUA_REGISTRY_URL).
	RegistryURL string
	// ListSignerFile is the certificate that signs the trusted lists
	// (FIKUA_LIST_SIGNER_FILE). Empty: the signer of the Ohvea sandbox lists.
	ListSignerFile string
	// TestIssuersFile is a PEM file of credential issuers accepted besides
	// the trusted lists (FIKUA_TEST_ISSUERS_FILE), for conformance tests
	// where the test suite signs the credentials. Empty: none.
	TestIssuersFile string
}

// Load reads configuration from environment variables, applying defaults
// where unset.
func Load() Config {
	return Config{
		Addr:            ListenAddr(),
		BaseURL:         getenv("FIKUA_BASE_URL", "https://ohvea-relying-party.fikua.com"),
		CertsDir:        getenv("FIKUA_CERTS_DIR", "./certs"),
		VerifierBaseURL: getenv("FIKUA_VERIFIER_BASE_URL", getenv("FIKUA_BASE_URL", "https://ohvea-relying-party.fikua.com")),
		OIDCClientsPath: getenv("OIDC_CLIENTS_PATH", ""),
		WalletURL:       getenv("FIKUA_WALLET_URL", ""),
		Registration:    getenv("FIKUA_REGISTRATION", ""),
		RegistrarURL:    getenv("FIKUA_REGISTRAR_URL", "https://ohvea-registrar.fikua.com"),
		RegistryURL:     getenv("FIKUA_REGISTRY_URL", "https://ohvea-attestation-registry.fikua.com"),
		ListSignerFile:  getenv("FIKUA_LIST_SIGNER_FILE", ""),
		TestIssuersFile: getenv("FIKUA_TEST_ISSUERS_FILE", ""),
	}
}

// ListenAddr is the address the server listens on (ADDR, default :8080).
func ListenAddr() string { return getenv("ADDR", ":8080") }

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
