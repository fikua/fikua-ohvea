// Package config loads this service's configuration from environment
// variables.
package config

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/fikua/fikua-ohvea/internal/platform/operatorauth"
)

// Config holds the Wallet Provider's runtime configuration.
type Config struct {
	Addr string
	// BaseURL is this Wallet Provider's own identifier — the `iss` of
	// every Wallet Instance Attestation (WIA) it issues.
	BaseURL string
	// WalletURL is the wallet this provider answers for: the client_id of its
	// attestations and the origin of its passkeys.
	WalletURL string
	// WalletName is the wallet solution, as in the trusted list.
	WalletName string
	// RefusedVersions are the withdrawn versions of the wallet.
	RefusedVersions []string
	// Local runs without a database (WALLET_PROVIDER_LOCAL=1): the units, the
	// revocations and the keys are lost on restart. Never in a deployment.
	Local bool
	// MaxKeys is the number of credential keys of all the units together: the
	// token keeps all of them in memory.
	MaxKeys int
	// MaxNewUnits is the number of wallets that one network can activate in a day,
	// and MaxNetworkKeys the number of credential keys of all of its wallets.
	MaxNewUnits, MaxNetworkKeys int
	// DatabaseURL keeps the wallet units.
	DatabaseURL string
	// WSCDPin opens the token that has the credential keys. It is a secret.
	WSCDPin string
	// WSCDLibrary is the PKCS#11 library, and WSCDLabel the label of the token.
	WSCDLibrary, WSCDLabel string
	// Operators says who may revoke a wallet unit. Empty Issuer: nobody.
	Operators operatorauth.Config
	// DSS* configure the Fikua Digital Signature Service (CSC v2.0)
	// credential every WIA is signed with. An Issuer decides whether to
	// trust a wallet instance based on this signature, so — like
	// fikua-lab-idp's OID4VP Verifier signing key — it belongs in the
	// DSS's HSM behind a real certificate, not a local PEM file. There is
	// no local-key fallback: a self-signed WIA proves nothing an Issuer
	// couldn't have generated itself, so a misconfigured DSS connection
	// fails the service at boot rather than serving attestations nobody
	// should trust.
	DSSURL                        string
	DSSClientID                   string
	DSSClientSecret               string
	DSSWalletProviderCredentialID string
	DSSCredentialPassword         string
}

// minPin is the shortest WSCD_PIN. The codes of the networks in the database come
// from it, so somebody can try PINs without the token, and nothing stops them.
const minPin = 32

// Load reads configuration from environment variables, applying defaults
// where unset.
func Load() (Config, error) {
	cfg := Config{
		Addr:                          ListenAddr(),
		BaseURL:                       getenv("FIKUA_BASE_URL", "https://ohvea-wallet-provider.fikua.com"),
		WalletURL:                     strings.TrimRight(getenv("WALLET_URL", "https://ohvea-wallet.fikua.com"), "/"),
		WalletName:                    getenv("WALLET_NAME", "Fikua Ohvea Wallet"),
		RefusedVersions:               strings.FieldsFunc(getenv("WALLET_VERSIONS_REFUSED", ""), func(r rune) bool { return r == ',' || r == ' ' }),
		DatabaseURL:                   getenv("WALLET_PROVIDER_DB_URL", ""),
		WSCDPin:                       getenv("WSCD_PIN", ""),
		WSCDLibrary:                   getenv("WSCD_LIBRARY", "/usr/lib/softhsm/libsofthsm2.so"),
		WSCDLabel:                     getenv("WSCD_LABEL", "ohvea-wallet-units"),
		DSSURL:                        getenv("FIKUA_DSS_URL", ""),
		DSSClientID:                   getenv("FIKUA_DSS_CLIENT_ID", ""),
		DSSClientSecret:               getenv("FIKUA_DSS_CLIENT_SECRET", ""),
		DSSWalletProviderCredentialID: getenv("FIKUA_DSS_WALLET_PROVIDER_CREDENTIAL_ID", "sandbox-wallet-provider-ohvea-001"),
		DSSCredentialPassword:         getenv("FIKUA_DSS_CREDENTIAL_PASSWORD", ""),
	}
	cfg.Operators = operatorauth.Config{
		Issuer: getenv("OPERATOR_ISSUER", ""), Audience: getenv("OPERATOR_AUDIENCE", cfg.BaseURL),
		Group: getenv("OPERATOR_GROUP", "ohvea-wallet-provider-operators"), JWKSURL: getenv("OPERATOR_JWKS_URL", ""),
	}
	if cfg.Operators.Issuer != "" && cfg.Operators.JWKSURL == "" {
		return Config{}, errors.New("config: OPERATOR_ISSUER is set but OPERATOR_JWKS_URL is not")
	}
	cfg.Local = getenv("WALLET_PROVIDER_LOCAL", "") == "1"
	if !cfg.Local && (cfg.DatabaseURL == "" || cfg.WSCDPin == "") {
		return Config{}, errors.New("config: WALLET_PROVIDER_DB_URL and WSCD_PIN are required: without them a restart loses the wallets, their keys and their revocations (WALLET_PROVIDER_LOCAL=1 for a local run)")
	}
	if cfg.DatabaseURL != "" && cfg.WSCDPin == "" {
		return Config{}, errors.New("config: WALLET_PROVIDER_DB_URL is set but WSCD_PIN is not: the credential keys would be lost on restart")
	}
	if cfg.WSCDPin != "" && len(cfg.WSCDPin) < minPin {
		return Config{}, fmt.Errorf("config: WSCD_PIN has less than %d characters: who has a copy of the database could find it", minPin)
	}
	var err error
	if cfg.MaxKeys, err = strconv.Atoi(getenv("WALLET_PROVIDER_MAX_KEYS", "3000")); err != nil || cfg.MaxKeys < 1 {
		return Config{}, errors.New("config: WALLET_PROVIDER_MAX_KEYS is not a number")
	}
	if cfg.MaxNewUnits, err = strconv.Atoi(getenv("WALLET_PROVIDER_MAX_NEW_WALLETS", "5")); err != nil || cfg.MaxNewUnits < 1 {
		return Config{}, errors.New("config: WALLET_PROVIDER_MAX_NEW_WALLETS is not a number")
	}
	if cfg.MaxNetworkKeys, err = strconv.Atoi(getenv("WALLET_PROVIDER_MAX_NETWORK_KEYS", "300")); err != nil || cfg.MaxNetworkKeys < 1 {
		return Config{}, errors.New("config: WALLET_PROVIDER_MAX_NETWORK_KEYS is not a number")
	}
	return cfg, nil
}

// ListenAddr is the address the server listens on (ADDR, default :8080).
func ListenAddr() string { return getenv("ADDR", ":8080") }

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
