// Package config loads the configuration of trust-lists from environment
// variables. Secrets are never logged: Config has no String method and main
// logs fields one by one.
package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/settings"
)

// DefaultBaseURL is where the lists are published.
const DefaultBaseURL = "https://ohvea-trust.fikua.com"

// DefaultInfoURL is the page that shows the lists to people.
const DefaultInfoURL = "https://ohvea-explorer.fikua.com/trust-lists"

// DefaultCredentialID is the Fikua Sign credential of the EU Scheme Operator.
const DefaultCredentialID = "sandbox-eu-scheme-operator-ohvea-002"

// Config is the runtime configuration.
type Config struct {
	Addr    string
	BaseURL string
	// InfoURL is where BaseURL sends a person: the lists publish BaseURL as
	// their SchemeInformationURI, and this service has no pages.
	InfoURL string
	// DatabaseURL selects PostgreSQL; empty keeps the versions in memory.
	DatabaseURL string
	// Interval between two checks of the lists.
	Interval time.Duration

	settings.Sign
	// National signs the national trusted list (TS 119 612); nil when its seal
	// is not configured: then that list and the List of the Lists are not
	// published.
	National *settings.Sign
}

// DefaultNationalCredentialID is the Fikua Sign credential of the national
// scheme operator.
const DefaultNationalCredentialID = "sandbox-national-scheme-operator-ohvea-001"

// Load reads the configuration with getenv (os.Getenv in main) and checks it.
func Load(getenv func(string) string) (Config, error) {
	get := settings.NewReader(getenv)
	base, err := get.URL("TRUST_LISTS_BASE_URL", DefaultBaseURL)
	if err != nil {
		return Config{}, err
	}
	info, err := get.URL("TRUST_LISTS_INFO_URL", DefaultInfoURL)
	if err != nil {
		return Config{}, err
	}
	interval, err := time.ParseDuration(get("TRUST_LISTS_INTERVAL", "24h"))
	if err != nil || interval <= 0 {
		return Config{}, fmt.Errorf("config: TRUST_LISTS_INTERVAL %q is not a positive duration", get("TRUST_LISTS_INTERVAL", ""))
	}
	sign, err := get.Sign("TRUST_LISTS_DEV_SIGNER", DefaultCredentialID)
	if err != nil {
		return Config{}, err
	}
	var national *settings.Sign
	if get("TL_DSS_CLIENT_ID", "") != "" || sign.UsesDevSigner() {
		s, err := get.SignWith("TL_DSS_", "TRUST_LISTS_DEV_SIGNER", DefaultNationalCredentialID)
		if err != nil {
			return Config{}, err
		}
		national = &s
	}
	return Config{
		Addr: get("ADDR", ":8080"), BaseURL: strings.TrimRight(base, "/"), InfoURL: info,
		DatabaseURL: get("DATABASE_URL", ""), Interval: interval, Sign: sign, National: national,
	}, nil
}
