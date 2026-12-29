package config

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	for _, k := range []string{"ADDR", "FIKUA_SIGNERS", "FIKUA_BASE_URL", "FIKUA_ATTESTATION_REGISTRY_URL", "FIKUA_ISSUABLE_SCHEMES",
		"FIKUA_CERTS_DIR", "FIKUA_DSS_URL", "FIKUA_DSS_CLIENT_ID", "FIKUA_DSS_CLIENT_SECRET", "FIKUA_DSS_CREDENTIAL_ID",
		"FIKUA_DSS_CREDENTIAL_PASSWORD", "FIKUA_DB_URL"} {
		t.Setenv(k, "")
	}
	cfg := Load()
	if cfg.Addr != ":8080" || cfg.BaseURL != "https://ohvea-issuer.fikua.com" || cfg.CertsDir != "./certs" ||
		cfg.RegistryRefreshInterval != 5*time.Minute || cfg.DSSURL != "" || cfg.DBURL != "" {
		t.Errorf("unexpected defaults %+v", cfg)
	}
	if want := []string{"urn:eudi:pid:1", "urn:fikua:padro:barcelona:1"}; !reflect.DeepEqual(cfg.IssuableSchemes, want) {
		t.Errorf("IssuableSchemes = %v, want %v", cfg.IssuableSchemes, want)
	}
}

func TestLoadReadsTheEnvironment(t *testing.T) {
	t.Setenv("FIKUA_BASE_URL", "https://issuer.example")
	t.Setenv("FIKUA_CERTS_DIR", "/etc/certs")
	t.Setenv("FIKUA_ISSUABLE_SCHEMES", " a , ,b,")
	t.Setenv("FIKUA_DSS_URL", "https://dss.example")
	t.Setenv("FIKUA_DB_URL", "postgres://x")
	cfg := Load()
	if cfg.BaseURL != "https://issuer.example" || cfg.CertsDir != "/etc/certs" ||
		cfg.DSSURL != "https://dss.example" || cfg.DBURL != "postgres://x" {
		t.Errorf("unexpected config %+v", cfg)
	}
	if want := []string{"a", "b"}; !reflect.DeepEqual(cfg.IssuableSchemes, want) {
		t.Errorf("IssuableSchemes = %v, want %v (blank entries dropped)", cfg.IssuableSchemes, want)
	}
}

func TestSchemeSignersReadTheirCredentials(t *testing.T) {
	t.Setenv("FIKUA_ISSUABLE_SCHEMES", "urn:eudi:pid:1,urn:fikua:padro:barcelona:1")
	t.Setenv("FIKUA_DSS_URL", "https://dss.test")
	t.Setenv("FIKUA_SIGNERS", "urn:fikua:padro:barcelona:1=pub_eaa")
	for _, k := range []string{"CLIENT_ID", "CLIENT_SECRET", "CREDENTIAL_ID", "CREDENTIAL_PASSWORD"} {
		t.Setenv("FIKUA_DSS_PUB_EAA_"+k, "v-"+k)
	}
	cfg := Load()
	if err := cfg.ValidateSigners(); err != nil {
		t.Fatal(err)
	}
	if len(cfg.SchemeSigners) != 1 || cfg.SchemeSigners[0].SchemeID != "urn:fikua:padro:barcelona:1" || cfg.SchemeSigners[0].CredentialID != "v-CREDENTIAL_ID" {
		t.Errorf("signers = %+v", cfg.SchemeSigners)
	}
}

func TestValidateSignersReportsProblems(t *testing.T) {
	cases := map[string]Config{
		"not in FIKUA_ISSUABLE_SCHEMES": {DSSURL: "x", SchemeSigners: []SchemeSigner{{SchemeID: "urn:x", Name: "X", ClientID: "a", ClientSecret: "b", CredentialID: "c", CredentialPassword: "d"}}},
		"are all required":              {DSSURL: "x", IssuableSchemes: []string{"urn:x"}, SchemeSigners: []SchemeSigner{{SchemeID: "urn:x", Name: "X"}}},
		"needs FIKUA_DSS_URL":           {IssuableSchemes: []string{"urn:x"}, SchemeSigners: []SchemeSigner{{SchemeID: "urn:x", Name: "X", ClientID: "a", ClientSecret: "b", CredentialID: "c", CredentialPassword: "d"}}},
		"<scheme id>=<NAME>":            {DSSURL: "x", SchemeSigners: []SchemeSigner{{SchemeID: "urn:x"}}},
	}
	for want, cfg := range cases {
		if err := cfg.ValidateSigners(); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: err = %v", want, err)
		}
	}
}

func TestOperatorsDefaults(t *testing.T) {
	t.Setenv("FIKUA_BASE_URL", "https://issuer.example.test")
	if ops := Load().Operators; ops.Issuer != "" || ops.JWKSURL != "" || ops.Audience != "https://issuer.example.test" || ops.Group != "issuer-operators" {
		t.Errorf("no issuer: %+v", ops)
	}
	t.Setenv("FIKUA_OPERATOR_ISSUER", "https://auth.example.test/realms/ohvea/")
	if ops := Load().Operators; ops.Issuer != "https://auth.example.test/realms/ohvea" || ops.JWKSURL != "https://auth.example.test/realms/ohvea/protocol/openid-connect/certs" {
		t.Errorf("issuer: %+v", ops)
	}
	t.Setenv("FIKUA_OPERATOR_JWKS_URL", "http://keycloak:8080/realms/ohvea/protocol/openid-connect/certs")
	t.Setenv("FIKUA_OPERATOR_GROUP", "ops")
	if ops := Load().Operators; ops.JWKSURL != "http://keycloak:8080/realms/ohvea/protocol/openid-connect/certs" || ops.Group != "ops" {
		t.Errorf("overrides: %+v", ops)
	}
}

func TestOperatorSessionsAllOrNone(t *testing.T) {
	if err := (Operators{}).Validate(); err != nil {
		t.Errorf("none: %v", err)
	}
	partial := Operators{Issuer: "https://auth.example.test/realms/ohvea", ClientID: "ohvea-issuer-portal"}
	if err := partial.Validate(); err == nil {
		t.Error("partial accepted")
	}
	full := Operators{Issuer: "i", ClientID: "c", ClientSecret: "s", SessionKey: "k", PortalURL: "https://p"}
	if err := full.Validate(); err != nil || !full.Sessions() {
		t.Errorf("full: %v", err)
	}
}

// The answer about the PID goes only to these wallets.
func TestTheWalletsOfThePID(t *testing.T) {
	for value, want := range map[string][]string{
		"":                                     {"https://ohvea-wallet.fikua.com"},
		"https://a.example, https://b.example": {"https://a.example", "https://b.example"},
	} {
		t.Setenv("FIKUA_PID_LOGIN_WALLETS", value)
		if got := Load().PIDLoginWallets; !reflect.DeepEqual(got, want) {
			t.Errorf("%q: %v", value, got)
		}
	}
}
