package oid4vci

import (
	"encoding/json"
	"reflect"
	"testing"
)

// What a wallet needs to encrypt (OID4VCI 1.0 §10, §12.2.4).
func TestTheMetadataOffersEncryption(t *testing.T) {
	key, err := NewRequestKey()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(BuildCredentialIssuerMetadata("https://issuer.test", nil, key, 10))
	if err != nil {
		t.Fatal(err)
	}
	type object = map[string]any
	var metadata struct {
		Request struct {
			JWKS struct {
				Keys []object `json:"keys"`
			} `json:"jwks"`
			Enc      []string `json:"enc_values_supported"`
			Required *bool    `json:"encryption_required"`
		} `json:"credential_request_encryption"`
		Response object `json:"credential_response_encryption"`
	}
	if err := json.Unmarshal(raw, &metadata); err != nil {
		t.Fatal(err)
	}
	request := metadata.Request
	if len(request.JWKS.Keys) != 1 || request.Required == nil || *request.Required || !reflect.DeepEqual(request.Enc, []string{"A128GCM", "A256GCM"}) {
		t.Fatalf("credential_request_encryption = %+v", request)
	}
	jwk := request.JWKS.Keys[0]
	for name, want := range (object{"kty": "EC", "crv": "P-256", "alg": "ECDH-ES", "use": "enc", "d": nil}) {
		if jwk[name] != want {
			t.Errorf("%s = %v, want %v", name, jwk[name], want)
		}
	}
	if kid, _ := jwk["kid"].(string); kid == "" {
		t.Error("the key has no kid")
	}
	if want := (object{"alg_values_supported": []any{"ECDH-ES"}, "enc_values_supported": []any{"A128GCM", "A256GCM"}, "encryption_required": false}); !reflect.DeepEqual(metadata.Response, want) {
		t.Errorf("credential_response_encryption = %v", metadata.Response)
	}
}
