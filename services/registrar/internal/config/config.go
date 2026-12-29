// Package config loads the configuration of the registrar from environment
// variables. Secrets are never logged: main logs fields one by one.
package config

import (
	"errors"
	"strings"

	"github.com/fikua/fikua-ohvea/internal/platform/operatorauth"
	"github.com/fikua/fikua-ohvea/internal/platform/settings"
)

// Defaults of the public deployment.
const (
	DefaultBaseURL      = "https://ohvea-registrar.fikua.com"
	DefaultInfoURL      = "https://ohvea-explorer.fikua.com/"
	DefaultCredentialID = "sandbox-registrar-ohvea-001"
	// DefaultCertificatesCredentialID is the seal of the provider of
	// registration certificates.
	DefaultCertificatesCredentialID = "sandbox-registration-certificate-provider-ohvea-001"
)

// Config is the runtime configuration.
type Config struct {
	Addr string
	// BaseURL is the public URL of the API: the iss of the answers and the
	// registryURI of every entity.
	BaseURL string
	// InfoURL is where GET / sends a person: this service has no pages.
	InfoURL string

	settings.Sign
	// Certificates is the seal of the registration certificates.
	Certificates settings.Sign

	// DatabaseURL keeps the changes of the register and the indexes of the
	// status list. Only a local run can do without it.
	DatabaseURL string
	// Operators says who may change the register. Empty Issuer: nobody.
	Operators operatorauth.Config
}

// Load reads the configuration with getenv (os.Getenv in main) and checks it.
func Load(getenv func(string) string) (Config, error) {
	get := settings.NewReader(getenv)
	base, err := get.URL("REGISTRAR_BASE_URL", DefaultBaseURL)
	if err != nil {
		return Config{}, err
	}
	info, err := get.URL("REGISTRAR_INFO_URL", DefaultInfoURL)
	if err != nil {
		return Config{}, err
	}
	sign, err := get.Sign("REGISTRAR_DEV_SIGNER", DefaultCredentialID)
	if err != nil {
		return Config{}, err
	}
	certificates, err := get.SignWith("WRPRC_DSS_", "REGISTRAR_DEV_SIGNER", DefaultCertificatesCredentialID)
	if err != nil {
		return Config{}, err
	}
	base = strings.TrimRight(base, "/")
	operators := operatorauth.Config{
		Issuer: get("OPERATOR_ISSUER", ""), Audience: get("OPERATOR_AUDIENCE", base), Group: get("OPERATOR_GROUP", "ohvea-registrar-operators"),
		JWKSURL: get("OPERATOR_JWKS_URL", ""),
	}
	if operators.Issuer != "" && operators.JWKSURL == "" {
		return Config{}, errors.New("config: OPERATOR_ISSUER is set but OPERATOR_JWKS_URL is not")
	}
	database := get("REGISTRAR_DB_URL", "")
	if database == "" && !sign.UsesDevSigner() {
		return Config{}, errors.New("config: no REGISTRAR_DB_URL: a restart would lose the suspensions and give the indexes of the status list again")
	}
	return Config{Certificates: certificates, DatabaseURL: database, Operators: operators, Addr: get("ADDR", ":8080"), BaseURL: base, InfoURL: info, Sign: sign}, nil
}
