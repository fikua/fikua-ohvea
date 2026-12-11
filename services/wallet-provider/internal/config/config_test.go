package config

import "testing"

func TestLoadDefaults(t *testing.T) {
	t.Setenv("FIKUA_BASE_URL", "")
	t.Setenv("FIKUA_DSS_WALLET_PROVIDER_CREDENTIAL_ID", "")
	c := Load()
	if c.BaseURL != "https://ohvea-wallet-provider.fikua.com" || c.DSSWalletProviderCredentialID != "sandbox-wallet-provider-ohvea-001" {
		t.Fatalf("defaults: base %q, credential %q", c.BaseURL, c.DSSWalletProviderCredentialID)
	}
}
