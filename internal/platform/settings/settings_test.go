package settings_test

import (
	"strings"
	"testing"

	"github.com/fikua/fikua-ohvea/internal/platform/settings"
)

func reader(m map[string]string) settings.Reader {
	return settings.NewReader(func(k string) string { return m[k] })
}

func TestReader(t *testing.T) {
	get := reader(map[string]string{"A": " a ", "B": "  ", "U": "ftp://x"})
	if get("A", "def") != "a" || get("B", "def") != "def" {
		t.Error("a value is not trimmed, or an empty one does not get the default")
	}
	if u, err := get.URL("MISSING", "https://x.example"); err != nil || u != "https://x.example" {
		t.Errorf("%q, %v", u, err)
	}
	if _, err := get.URL("U", ""); err == nil || !strings.Contains(err.Error(), "U ") {
		t.Errorf("err = %v", err)
	}
}

func TestSign(t *testing.T) {
	if _, err := reader(nil).Sign("DEV", "c"); err == nil || !strings.Contains(err.Error(), "DEV=1") {
		t.Errorf("err = %v", err)
	}
	s, err := reader(map[string]string{"DEV": "1"}).Sign("DEV", "c")
	if err != nil || !s.UsesDevSigner() || s.CredentialID != "c" {
		t.Errorf("%v, dev signer %v", err, s.UsesDevSigner())
	}

	vars := map[string]string{
		"DEV": "1", "FIKUA_DSS_URL": "https://dss.example", "FIKUA_DSS_CLIENT_ID": "id",
		"FIKUA_DSS_CLIENT_SECRET": "secret", "FIKUA_DSS_CREDENTIAL_PASSWORD": "pin",
	}
	s, err = reader(vars).Sign("DEV", "c")
	if err != nil || s.UsesDevSigner() || s.Client() == nil {
		t.Errorf("%v: the throw-away key wins over Fikua Sign", err)
	}
	delete(vars, "FIKUA_DSS_CLIENT_ID")
	delete(vars, "FIKUA_DSS_CLIENT_SECRET")
	_, err = reader(vars).Sign("DEV", "c")
	if err == nil || !strings.Contains(err.Error(), "FIKUA_DSS_CLIENT_ID, FIKUA_DSS_CLIENT_SECRET are") || strings.Contains(err.Error(), "pin") {
		t.Errorf("err = %v", err)
	}
}
