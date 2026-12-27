package residents_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/residents"
)

func TestFind(t *testing.T) {
	r, err := residents.Load("")
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		person residents.Person
		found  bool
	}{
		"a resident":        {residents.Person{GivenName: "LAIA", FamilyName: "Puig  Serra", BirthDate: "1992-03-14"}, true},
		"another birthday":  {residents.Person{GivenName: "Laia", FamilyName: "Puig Serra", BirthDate: "1992-03-15"}, false},
		"not a resident":    {residents.Person{GivenName: "Ada", FamilyName: "Prova", BirthDate: "1990-01-01"}, false},
		"nothing disclosed": {residents.Person{}, false},
	} {
		data, ok := r.Find(tc.person)
		if ok != tc.found || ok && data["document_number"] != "00000000T" {
			t.Errorf("%s: %v, %v", name, data, ok)
		}
	}
}

func TestLoadRefusesWhatItCannotTellApart(t *testing.T) {
	one := `{"given_name":"A","family_name":"B","birth_date":"1990-01-01"}`
	for name, content := range map[string]string{
		"twice": `[` + one + `,` + one + `]`, "no date": `[{"given_name":"A","family_name":"B"}]`, "not a list": one,
	} {
		file := filepath.Join(t.TempDir(), "r.json")
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := residents.Load(file); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := residents.Load("/does/not/exist"); err == nil {
		t.Error("a missing file was accepted")
	}
}
