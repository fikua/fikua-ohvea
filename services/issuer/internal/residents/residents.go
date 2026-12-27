// Package residents is the authentic source of the padró in the sandbox: a
// file of invented people. A real one is the register of the city council,
// behind the same interface.
package residents

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Person is who the holder is, as their PID says.
type Person struct{ GivenName, FamilyName, BirthDate string }

// Register finds the data of one person.
type Register struct{ people []map[string]string }

//go:embed test-residents.json
var testResidents []byte

// Load reads the register of file; empty for the invented people of the sandbox.
// Each entry has the inputs of the scheme by name (claimset.Parse).
func Load(file string) (*Register, error) {
	raw := testResidents
	if file != "" {
		var err error
		if raw, err = os.ReadFile(file); err != nil {
			return nil, fmt.Errorf("residents: %w", err)
		}
	}
	var r Register
	if err := json.Unmarshal(raw, &r.people); err != nil {
		return nil, fmt.Errorf("residents: %w", err)
	}
	seen := map[Person]bool{}
	for _, p := range r.people {
		person := Person{key(p["given_name"]), key(p["family_name"]), p["birth_date"]}
		if person.GivenName == "" || person.FamilyName == "" || person.BirthDate == "" {
			return nil, errors.New("residents: an entry has no name or date of birth")
		}
		if seen[person] {
			// Two people that the PID cannot tell apart: neither can be served.
			return nil, errors.New("residents: two entries have the same name and date of birth")
		}
		seen[person] = true
	}
	return &r, nil
}

// Find returns the data of person. ok is false for who is not a resident.
func (r *Register) Find(person Person) (data map[string]string, ok bool) {
	if person.GivenName == "" || person.FamilyName == "" || person.BirthDate == "" {
		return nil, false
	}
	for _, p := range r.people {
		if key(p["given_name"]) == key(person.GivenName) && key(p["family_name"]) == key(person.FamilyName) && p["birth_date"] == person.BirthDate {
			return p, true
		}
	}
	return nil, false
}

// key compares names without case or repeated spaces. Accents count.
func key(name string) string { return strings.ToLower(strings.Join(strings.Fields(name), " ")) }
