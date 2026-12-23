// Package config loads the configuration of the registrar from environment
// variables. Secrets are never logged: main logs fields one by one.
package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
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
		BaseURL:            strings.TrimRight(get("REGISTRAR_BASE_URL", DefaultBaseURL), "/"),
		InfoURL:            get("REGISTRAR_INFO_URL", DefaultInfoURL),
		SignURL:            get("FIKUA_DSS_URL", ""),
		SignClientID:       get("FIKUA_DSS_CLIENT_ID", ""),
		SignClientSecret:   get("FIKUA_DSS_CLIENT_SECRET", ""),
		CredentialID:       get("FIKUA_DSS_CREDENTIAL_ID", DefaultCredentialID),
		CredentialPassword: get("FIKUA_DSS_CREDENTIAL_PASSWORD", ""),
		DevSigner:          get("REGISTRAR_DEV_SIGNER", "") == "1",
	}
	return c, c.validate()
}

func isHTTP(u string) bool {
	return strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")
}

func (c Config) validate() error {
	if !isHTTP(c.BaseURL) {
		return fmt.Errorf("config: REGISTRAR_BASE_URL %q is not an http(s) URL", c.BaseURL)
	}
	if !isHTTP(c.InfoURL) {
		return fmt.Errorf("config: REGISTRAR_INFO_URL %q is not an http(s) URL", c.InfoURL)
	}
	if c.SignURL == "" {
		if c.DevSigner {
			return nil
		}
		return errors.New("config: no Fikua Sign configured (FIKUA_DSS_URL); set REGISTRAR_DEV_SIGNER=1 to sign with a throw-away key in a local run")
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
		slices.Sort(missing)
		return fmt.Errorf("config: FIKUA_DSS_URL is set but %s are not", strings.Join(missing, ", "))
	}
	return nil
}

// UsesDevSigner says whether the answers are signed with the throw-away key:
// only when Fikua Sign is not configured.
func (c Config) UsesDevSigner() bool { return c.SignURL == "" && c.DevSigner }
