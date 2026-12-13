// Package config reads the demo backend's configuration from the
// environment.
package config

import (
	"encoding/base64"
	"errors"
	"os"
	"strings"
)

// Config is the demo backend's configuration.
type Config struct {
	Addr string
	// BaseURL is this backend's public URL (callbacks hang from it).
	BaseURL string
	// FrontURL is the demo portal, the only origin that calls this backend.
	FrontURL string
	// OIDC is the demo's client of the realm ohvea.
	OIDC OIDC
	// SessionKey encrypts the session cookies: 32 bytes.
	SessionKey []byte
}

// OIDC is the confidential client of the realm.
type OIDC struct {
	// Issuer is the realm's URL, e.g. https://auth.fikua.com/realms/ohvea.
	Issuer string
	// TokenURL and JWKSURL are the realm's endpoints as this backend
	// reaches them; Keycloak's of Issuer by default.
	TokenURL     string
	JWKSURL      string
	ClientID     string
	ClientSecret string
}

// Load reads the configuration. Missing values are an error: the backend
// has nothing to do without its client.
func Load() (Config, error) {
	issuer := strings.TrimSuffix(os.Getenv("FIKUA_OIDC_ISSUER"), "/")
	key, err := base64.StdEncoding.DecodeString(os.Getenv("FIKUA_SESSION_KEY"))
	if err != nil {
		return Config{}, errors.New("FIKUA_SESSION_KEY is not base64")
	}
	cfg := Config{
		Addr:     ListenAddr(),
		BaseURL:  strings.TrimSuffix(getenv("FIKUA_BASE_URL", "https://ohvea-demo-api.fikua.com"), "/"),
		FrontURL: strings.TrimSuffix(getenv("FIKUA_FRONT_URL", "https://ohvea-demo.fikua.com"), "/"),
		OIDC: OIDC{
			Issuer:       issuer,
			TokenURL:     getenv("FIKUA_OIDC_TOKEN_URL", issuer+"/protocol/openid-connect/token"),
			JWKSURL:      getenv("FIKUA_OIDC_JWKS_URL", issuer+"/protocol/openid-connect/certs"),
			ClientID:     getenv("FIKUA_OIDC_CLIENT_ID", "ohvea-demo"),
			ClientSecret: os.Getenv("FIKUA_OIDC_CLIENT_SECRET"),
		},
		SessionKey: key,
	}
	if cfg.OIDC.Issuer == "" || cfg.OIDC.ClientSecret == "" || len(cfg.SessionKey) != 32 {
		return Config{}, errors.New("FIKUA_OIDC_ISSUER, FIKUA_OIDC_CLIENT_SECRET and a 32-byte FIKUA_SESSION_KEY are required")
	}
	return cfg, nil
}

// ListenAddr is the address the server listens on.
func ListenAddr() string { return getenv("ADDR", ":8080") }

func getenv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
