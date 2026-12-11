package config

import "testing"

func TestLoadDefaults(t *testing.T) {
	for _, k := range []string{"FIKUA_BASE_URL", "FIKUA_VERIFIER_BASE_URL"} {
		t.Setenv(k, "")
	}
	c := Load()
	if c.BaseURL != "https://ohvea-relying-party.fikua.com" || c.VerifierBaseURL != c.BaseURL {
		t.Fatalf("defaults: base %q, verifier %q", c.BaseURL, c.VerifierBaseURL)
	}
}

func TestVerifierBaseURLFollowsBaseURL(t *testing.T) {
	t.Setenv("FIKUA_VERIFIER_BASE_URL", "")
	t.Setenv("FIKUA_BASE_URL", "https://rp.example.org")
	if c := Load(); c.VerifierBaseURL != "https://rp.example.org" {
		t.Fatalf("verifier base = %q", c.VerifierBaseURL)
	}
}
