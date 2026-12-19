package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/config"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestDefaultsNeedASigner(t *testing.T) {
	if _, err := config.Load(env(nil)); err == nil {
		t.Fatal("started without a signer")
	}
	c, err := config.Load(env(map[string]string{"TRUST_LISTS_DEV_SIGNER": "1"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL != "https://ohvea-trust.fikua.com" || c.InfoURL != "https://ohvea-explorer.fikua.com/trust-lists" || c.Addr != ":8080" || c.Interval != 24*time.Hour ||
		c.DatabaseURL != "" || c.CredentialID != "sandbox-eu-scheme-operator-ohvea-002" || !c.UsesDevSigner() {
		t.Errorf("%+v", c)
	}
}

func TestFikuaSign(t *testing.T) {
	m := map[string]string{
		"FIKUA_DSS_URL": "https://dss.example", "FIKUA_DSS_CLIENT_ID": "id", "FIKUA_DSS_CLIENT_SECRET": "secret",
		"FIKUA_DSS_CREDENTIAL_PASSWORD": "pin", "TRUST_LISTS_BASE_URL": "http://localhost:8080/",
		"DATABASE_URL": "postgres://x", "TRUST_LISTS_INTERVAL": "1h", "TRUST_LISTS_DEV_SIGNER": "1",
	}
	c, err := config.Load(env(m))
	if err != nil {
		t.Fatal(err)
	}
	if c.UsesDevSigner() || c.BaseURL != "http://localhost:8080" || c.Interval != time.Hour || c.SignURL == "" {
		t.Errorf("%+v", c)
	}
	delete(m, "FIKUA_DSS_CLIENT_SECRET")
	_, err = config.Load(env(m))
	if err == nil || !strings.Contains(err.Error(), "FIKUA_DSS_CLIENT_SECRET") || strings.Contains(err.Error(), "pin") {
		t.Errorf("err = %v", err)
	}
}

func TestBadValues(t *testing.T) {
	for k, v := range map[string]string{"TRUST_LISTS_BASE_URL": "ftp://x", "TRUST_LISTS_INFO_URL": "ftp://x", "TRUST_LISTS_INTERVAL": "soon"} {
		if _, err := config.Load(env(map[string]string{"TRUST_LISTS_DEV_SIGNER": "1", k: v})); err == nil {
			t.Errorf("%s=%s accepted", k, v)
		}
	}
	if _, err := config.Load(env(map[string]string{"TRUST_LISTS_DEV_SIGNER": "1", "TRUST_LISTS_INTERVAL": "-1h"})); err == nil {
		t.Error("negative interval accepted")
	}
}
