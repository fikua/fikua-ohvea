package oauth2

import "testing"

func TestHTUMatchesAfterNormalisation(t *testing.T) {
	const expected = "https://issuer.example.test/oid4vci/v1/credential"
	for claimed, want := range map[string]bool{
		expected: true,
		"HTTPS://ISSUER.EXAMPLE.TEST/oid4vci/v1/credential":      true,  // scheme and host are case-insensitive
		"https://issuer.example.test:443/oid4vci/v1/credential":  true,  // default port
		"https://issuer.example.test/oid4vci/v1/credential?x=1":  true,  // query ignored
		"https://issuer.example.test/oid4vci/v1/credential#f":    true,  // fragment ignored
		"https://issuer.example.test/OID4VCI/v1/credential":      false, // the path is case-sensitive
		"https://issuer.example.test:8443/oid4vci/v1/credential": false,
		"http://issuer.example.test/oid4vci/v1/credential":       false,
		"https://other.example.test/oid4vci/v1/credential":       false,
	} {
		if got := htuMatches(claimed, expected); got != want {
			t.Errorf("htuMatches(%q) = %v, want %v", claimed, got, want)
		}
	}
	if !htuMatches("https://issuer.example.test", "https://issuer.example.test/") {
		t.Error("an empty path must equal /")
	}
}
