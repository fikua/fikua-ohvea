package config_test

import (
	"strings"
	"testing"

	"github.com/fikua/fikua-ohvea/services/registrar/internal/config"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoad(t *testing.T) {
	c, err := config.Load(env(map[string]string{"REGISTRAR_DEV_SIGNER": "1", "REGISTRAR_BASE_URL": "http://localhost:8080/"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL != "http://localhost:8080" || c.Addr != ":8080" || !c.UsesDevSigner() {
		t.Errorf("unexpected configuration: %+v", c)
	}

	signed := map[string]string{
		"FIKUA_DSS_URL": "https://dss.example", "FIKUA_DSS_CLIENT_ID": "a", "FIKUA_DSS_CLIENT_SECRET": "b",
		"FIKUA_DSS_CREDENTIAL_PASSWORD": "c", "REGISTRAR_DEV_SIGNER": "1", "REGISTRAR_DB_URL": "postgres://x",
		"WRPRC_DSS_CLIENT_ID": "d", "WRPRC_DSS_CLIENT_SECRET": "e", "WRPRC_DSS_CREDENTIAL_PASSWORD": "f",
	}
	c, err = config.Load(env(signed))
	if err != nil {
		t.Fatal(err)
	}
	if c.UsesDevSigner() {
		t.Error("the throw-away key wins over Fikua Sign")
	}
	if c.SignClientID != "a" || c.Certificates.SignClientID != "d" || c.CredentialID == c.Certificates.CredentialID {
		t.Error("the two seals are mixed")
	}
}

func TestLoadRefuses(t *testing.T) {
	for want, vars := range map[string]map[string]string{
		"no Fikua Sign configured": {},
		"FIKUA_DSS_CLIENT_ID, FIKUA_DSS_CLIENT_SECRET, FIKUA_DSS_CREDENTIAL_PASSWORD": {"FIKUA_DSS_URL": "https://dss.example"},
		"WRPRC_DSS_CLIENT_ID, WRPRC_DSS_CLIENT_SECRET":                                {"FIKUA_DSS_URL": "https://dss.example", "FIKUA_DSS_CLIENT_ID": "a", "FIKUA_DSS_CLIENT_SECRET": "b", "FIKUA_DSS_CREDENTIAL_PASSWORD": "c"},
		"REGISTRAR_DB_URL": {"FIKUA_DSS_URL": "https://dss.example", "FIKUA_DSS_CLIENT_ID": "a", "FIKUA_DSS_CLIENT_SECRET": "b", "FIKUA_DSS_CREDENTIAL_PASSWORD": "c",
			"WRPRC_DSS_CLIENT_ID": "d", "WRPRC_DSS_CLIENT_SECRET": "e", "WRPRC_DSS_CREDENTIAL_PASSWORD": "f"},
		"OPERATOR_JWKS_URL":  {"REGISTRAR_DEV_SIGNER": "1", "OPERATOR_ISSUER": "https://idp.example"},
		"REGISTRAR_BASE_URL": {"REGISTRAR_DEV_SIGNER": "1", "REGISTRAR_BASE_URL": "example"},
		"REGISTRAR_INFO_URL": {"REGISTRAR_DEV_SIGNER": "1", "REGISTRAR_INFO_URL": "example"},
	} {
		if _, err := config.Load(env(vars)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want an error with %q", err, want)
		}
	}
}
