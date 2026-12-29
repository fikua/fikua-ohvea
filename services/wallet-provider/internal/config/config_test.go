package config

import "testing"

func TestLoadDefaults(t *testing.T) {
	t.Setenv("FIKUA_BASE_URL", "")
	t.Setenv("WALLET_PROVIDER_LOCAL", "1")
	t.Setenv("FIKUA_DSS_WALLET_PROVIDER_CREDENTIAL_ID", "")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.BaseURL != "https://ohvea-wallet-provider.fikua.com" || c.DSSWalletProviderCredentialID != "sandbox-wallet-provider-ohvea-001" {
		t.Fatalf("defaults: base %q, credential %q", c.BaseURL, c.DSSWalletProviderCredentialID)
	}
}

func TestADeploymentKeepsItsState(t *testing.T) {
	const pin = "0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		db, pin, local string
		ok             bool
	}{
		{"", "", "", false},
		{"", pin, "", false},
		{"postgres://db", "", "", false},
		{"postgres://db", "", "1", false},
		{"postgres://db", pin, "", true},
		{"postgres://db", pin[1:], "", false},
		{"", "", "1", true},
	} {
		t.Setenv("WALLET_PROVIDER_DB_URL", tc.db)
		t.Setenv("WSCD_PIN", tc.pin)
		t.Setenv("WALLET_PROVIDER_LOCAL", tc.local)
		if _, err := Load(); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}

func TestTheLimitOfKeys(t *testing.T) {
	t.Setenv("WALLET_PROVIDER_LOCAL", "1")
	for value, want := range map[string]int{"": 3000, "500": 500, "0": 0, "-1": 0, "many": 0} {
		t.Setenv("WALLET_PROVIDER_MAX_KEYS", value)
		if c, err := Load(); c.MaxKeys != want || (err == nil) != (want > 0) {
			t.Errorf("%q: %d, %v", value, c.MaxKeys, err)
		}
	}
}

func TestTheLimitOfNewWallets(t *testing.T) {
	t.Setenv("WALLET_PROVIDER_LOCAL", "1")
	for value, want := range map[string]int{"": 5, "50": 50, "0": 0, "many": 0} {
		t.Setenv("WALLET_PROVIDER_MAX_NEW_WALLETS", value)
		if c, err := Load(); c.MaxNewUnits != want || (err == nil) != (want > 0) {
			t.Errorf("%q: %d, %v", value, c.MaxNewUnits, err)
		}
	}
}

func TestTheLimitOfKeysOfANetwork(t *testing.T) {
	t.Setenv("WALLET_PROVIDER_LOCAL", "1")
	for value, want := range map[string]int{"": 300, "50": 50, "0": 0, "many": 0} {
		t.Setenv("WALLET_PROVIDER_MAX_NETWORK_KEYS", value)
		if c, err := Load(); c.MaxNetworkKeys != want || (err == nil) != (want > 0) {
			t.Errorf("%q: %d, %v", value, c.MaxNetworkKeys, err)
		}
	}
}
