package disclosure

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSandboxPolicies(t *testing.T) {
	policies, err := Load("", "https://issuer.test")
	if err != nil {
		t.Fatal(err)
	}
	p, ok := policies.ByName("padro-barcelona-1")
	if !ok || p.ID != "https://issuer.test/disclosure-policies/padro-barcelona-1" || len(p.RelyingParties) == 0 {
		t.Errorf("policy = %+v", p)
	}
	if _, ok := policies.ByName(""); ok {
		t.Error("an empty name gives a policy")
	}
}

func TestAPolicyThatIsNotClear(t *testing.T) {
	for name, content := range map[string]string{
		"no JSON":                    `x`,
		"empty":                      `{"s": null}`,
		"no id":                      `{"s": {"description": "d", "no_restrictions": true}}`,
		"an id that is not a name":   `{"s": {"id": "a/b", "description": "d", "no_restrictions": true}}`,
		"nothing said":               `{"s": {"id": "a", "description": "d"}}`,
		"both":                       `{"s": {"id": "a", "description": "d", "no_restrictions": true, "authorized_entitlements": ["e"]}}`,
		"a relying party without id": `{"s": {"id": "a", "description": "d", "authorized_relying_parties": [{"service": "x"}]}}`,
	} {
		file := filepath.Join(t.TempDir(), "p.json")
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(file, "https://issuer.test"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
