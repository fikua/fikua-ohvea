package config

import "testing"

func TestLoadDefaults(t *testing.T) {
	t.Setenv("FIKUA_BASE_URL", "")
	t.Setenv("FIKUA_DSS_WALLET_PROVIDER_CREDENTIAL_ID", "")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL != "https://ohvea-wallet-provider.fikua.com" || c.DSSWalletProviderCredentialID != "sandbox-wallet-provider-ohvea-001" {
		t.Fatalf("defaults: base %q, credential %q", c.BaseURL, c.DSSWalletProviderCredentialID)
	}
}

func TestStoredKeysNeedTheMasterKey(t *testing.T) {
	t.Setenv("WALLET_PROVIDER_DB_URL", "postgres://db")
	t.Setenv("WSCD_MASTER_KEY", "")
	if _, err := Load(); err == nil {
		t.Fatal("a database without the master key loses the keys on restart")
	}
}
