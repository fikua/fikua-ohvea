package oid4vci

import (
	"encoding/json"
	"testing"
)

func newRequestKey(t *testing.T) *RequestKey {
	t.Helper()
	key, err := NewRequestKey()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestBuildCredentialIssuerMetadataIsItsOwnAuthorizationServer(t *testing.T) {
	m := BuildCredentialIssuerMetadata("https://issuer.test", map[string]any{"pid": map[string]any{}}, newRequestKey(t))
	if m.CredentialIssuer != "https://issuer.test" ||
		m.CredentialEndpoint != "https://issuer.test/oid4vci/v1/credential" ||
		m.NonceEndpoint != "https://issuer.test/oid4vci/v1/nonce" ||
		m.NotificationEndpoint != "https://issuer.test/oid4vci/v1/notification" {
		t.Errorf("unexpected endpoints %+v", m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	for _, absent := range []string{"authorization_servers", "batch_credential_issuance"} {
		if _, present := doc[absent]; present {
			t.Errorf("%s must be omitted", absent)
		}
	}
	if _, ok := doc["credential_configurations_supported"].(map[string]any)["pid"]; !ok {
		t.Error("the configurations passed in must be published")
	}
}
