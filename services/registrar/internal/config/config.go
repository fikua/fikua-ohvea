// Package config loads the configuration of the registrar from environment
// variables. Secrets are never logged: main logs fields one by one.
package config

import (
	"strings"

	"github.com/fikua/fikua-ohvea/internal/platform/settings"
)

// Defaults of the public deployment.
const (
	DefaultBaseURL      = "https://ohvea-registrar.fikua.com"
	DefaultInfoURL      = "https://ohvea-explorer.fikua.com/"
	DefaultCredentialID = "sandbox-registrar-ohvea-001"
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
	return Config{Addr: get("ADDR", ":8080"), BaseURL: strings.TrimRight(base, "/"), InfoURL: info, Sign: sign}, nil
}
