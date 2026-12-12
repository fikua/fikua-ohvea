package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
)

func remoteKey(t *testing.T) *SigningKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewRemote(k, nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestKeySetJSONListsEachKeyOnce(t *testing.T) {
	a, b := remoteKey(t), remoteKey(t)
	raw, err := KeySetJSON(a, nil, b, a)
	if err != nil {
		t.Fatal(err)
	}
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		t.Fatal(err)
	}
	if len(set.Keys) != 2 || set.Keys[0]["kid"] != a.KID() || set.Keys[1]["kid"] != b.KID() {
		t.Errorf("keys = %v", set.Keys)
	}
}
