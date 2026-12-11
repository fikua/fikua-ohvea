// Package config loads the configuration of trust-lists from environment
// variables. Secrets are never logged: Config has no String method and main
// logs fields one by one.
package config

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// DefaultBaseURL is where the lists are published.
const DefaultBaseURL = "https://ohvea-trust.fikua.com"

// DefaultCredentialID is the Fikua Sign credential of the EU Scheme Operator.
const DefaultCredentialID = "sandbox-eu-scheme-operator-ohvea-002"

// Config is the runtime configuration.
type Config struct {
	Addr    string
	BaseURL string
	// DatabaseURL selects PostgreSQL; empty keeps the versions in memory.
	DatabaseURL string
	// Interval between two checks of the lists.
	Interval time.Duration

	// Fikua Sign (CSC v2).
	SignURL            string
	SignClientID       string
	SignClientSecret   string
	CredentialID       string
	CredentialPassword string

	// DevSigner signs with a throw-away key. Local runs only.
	DevSigner bool
}

// Load reads the configuration with getenv (os.Getenv in main) and checks it.
func Load(getenv func(string) string) (Config, error) {
	get := func(key, def string) string {
		if v := strings.TrimSpace(getenv(key)); v != "" {
			return v
		}
		return def
	}
	c := Config{
		Addr:               get("ADDR", ":8080"),
		BaseURL:            strings.TrimRight(get("TRUST_LISTS_BASE_URL", DefaultBaseURL), "/"),
		DatabaseURL:        get("DATABASE_URL", ""),
		Interval:           24 * time.Hour,
		SignURL:            get("FIKUA_DSS_URL", ""),
		SignClientID:       get("FIKUA_DSS_CLIENT_ID", ""),
		SignClientSecret:   get("FIKUA_DSS_CLIENT_SECRET", ""),
		CredentialID:       get("FIKUA_DSS_CREDENTIAL_ID", DefaultCredentialID),
		CredentialPassword: get("FIKUA_DSS_CREDENTIAL_PASSWORD", ""),
		DevSigner:          get("TRUST_LISTS_DEV_SIGNER", "") == "1",
	}
	if v := get("TRUST_LISTS_INTERVAL", ""); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return Config{}, fmt.Errorf("config: TRUST_LISTS_INTERVAL %q is not a positive duration", v)
		}
		c.Interval = d
	}
	return c, c.validate()
}

func (c Config) validate() error {
	if !strings.HasPrefix(c.BaseURL, "http://") && !strings.HasPrefix(c.BaseURL, "https://") {
		return fmt.Errorf("config: TRUST_LISTS_BASE_URL %q is not an http(s) URL", c.BaseURL)
	}
	if c.SignURL == "" {
		if c.DevSigner {
			return nil
		}
		return errors.New("config: no Fikua Sign configured (FIKUA_DSS_URL); set TRUST_LISTS_DEV_SIGNER=1 to sign with a throw-away key in a local run")
	}
	var missing []string
	for k, v := range map[string]string{
		"FIKUA_DSS_CLIENT_ID":           c.SignClientID,
		"FIKUA_DSS_CLIENT_SECRET":       c.SignClientSecret,
		"FIKUA_DSS_CREDENTIAL_PASSWORD": c.CredentialPassword,
	} {
		if v == "" {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("config: FIKUA_DSS_URL is set but %s are not", strings.Join(missing, ", "))
	}
	return nil
}

// UsesDevSigner says whether the lists are signed with the throw-away key:
// only when Fikua Sign is not configured.
func (c Config) UsesDevSigner() bool { return c.SignURL == "" && c.DevSigner }
