package oidcclients

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func load(t *testing.T, content string) (*Registry, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(path)
}

var oneAPIClient = `
api_clients:
  - client_id: demo
    secret_sha256: ` + fmt.Sprintf("%x", sha256.Sum256([]byte("secret"))) + `
    intended_uses: [sign-in]
credential_scopes:
  - {name: a, credential_type: t}
  - {name: b, credential_type: t, intended_use: sign-in}
`

func TestAPIClients(t *testing.T) {
	r, err := load(t, oneAPIClient)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, secret, use string
		known, allowed  bool
	}{
		{"demo", "secret", "sign-in", true, true},
		{"demo", "secret", "other", true, false},
		{"demo", "wrong", "sign-in", false, false},
		{"other", "secret", "sign-in", false, false},
		{"", "", "", false, false},
	} {
		if known, allowed := r.AuthenticateAPI(tc.id, tc.secret, tc.use); known != tc.known || allowed != tc.allowed {
			t.Errorf("%+v: %v %v", tc, known, allowed)
		}
	}
	if got := r.ScopesWithoutUse(); len(got) != 1 || got[0] != "a" {
		t.Errorf("scopes without use = %v", got)
	}
}

func TestAPIClientsRefused(t *testing.T) {
	for name, content := range map[string]string{
		"no secret":      "api_clients: [{client_id: a, intended_uses: [u]}]",
		"a plain secret": "api_clients: [{client_id: a, secret_sha256: secret, intended_uses: [u]}]",
		"no uses":        "api_clients: [{client_id: a, secret_sha256: 2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b}]",
	} {
		if _, err := load(t, content); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
