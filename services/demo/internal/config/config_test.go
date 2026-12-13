package config

import (
	"encoding/base64"
	"testing"
)

func TestLoadRequiresTheClient(t *testing.T) {
	t.Setenv("FIKUA_OIDC_ISSUER", "")
	t.Setenv("FIKUA_OIDC_CLIENT_SECRET", "")
	t.Setenv("FIKUA_SESSION_KEY", "")
	if _, err := Load(); err == nil {
		t.Fatal("empty configuration accepted")
	}
	t.Setenv("FIKUA_SESSION_KEY", "%%%")
	if _, err := Load(); err == nil {
		t.Fatal("non-base64 key accepted")
	}
}

func TestLoadDefaults(t *testing.T) {
	t.Setenv("FIKUA_OIDC_ISSUER", "https://auth.example.test/realms/ohvea/")
	t.Setenv("FIKUA_OIDC_CLIENT_SECRET", "s")
	t.Setenv("FIKUA_SESSION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
	t.Setenv("ADDR", "")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Addr != ":8080" || cfg.OIDC.Issuer != "https://auth.example.test/realms/ohvea" || cfg.OIDC.ClientID != "ohvea-demo" ||
		cfg.OIDC.JWKSURL != "https://auth.example.test/realms/ohvea/protocol/openid-connect/certs" ||
		cfg.FrontURL != "https://ohvea-demo.fikua.com" || cfg.BaseURL != "https://ohvea-demo-api.fikua.com" {
		t.Fatalf("cfg = %+v", cfg)
	}
}
