package credentialconfig

import (
	"testing"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
)

func TestBuildClaims_PropagatesMandatoryFromPresence(t *testing.T) {
	claims := buildClaims([]registryclient.ClaimDefinition{
		{DataIdentifier: "given_name", Path: []string{"given_name"}, DataType: "string", Presence: registryclient.PresenceMandatory},
		{DataIdentifier: "email", Path: []string{"email"}, DataType: "string", Presence: registryclient.PresenceOptional},
		{DataIdentifier: "birth_place", Path: []string{"birth_place"}, DataType: "string", Presence: registryclient.PresenceConditional},
	})

	byPath := make(map[string]Claim, len(claims))
	for _, c := range claims {
		byPath[c.Path[0]] = c
	}

	if !byPath["given_name"].Mandatory {
		t.Error("given_name (PresenceMandatory) should be Mandatory=true")
	}
	if byPath["email"].Mandatory {
		t.Error("email (PresenceOptional) should be Mandatory=false")
	}
	if byPath["birth_place"].Mandatory {
		t.Error("birth_place (PresenceConditional) should be Mandatory=false — conditional is not the same as required")
	}
}

func TestBuildClaims_ListsEveryClaimWithItsPath(t *testing.T) {
	claims := buildClaims([]registryclient.ClaimDefinition{
		{DataIdentifier: "given_name", Path: []string{"given_name"}, Presence: registryclient.PresenceMandatory},
		{DataIdentifier: "nationality", Path: []string{"nationalities"}, ValueType: registryclient.ValueCountries},
		{DataIdentifier: "resident_city", Path: []string{"address", "locality"}},
	})
	if len(claims) != 3 || len(claims[2].Path) != 2 || claims[2].Path[1] != "locality" {
		t.Fatalf("claims = %+v", claims)
	}
}
