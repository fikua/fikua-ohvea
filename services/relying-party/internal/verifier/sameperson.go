package verifier

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
)

// How the credentials of one presentation are known to be of the same person
// (ARF 3.0 §6.6.3.10.1). A shared holder key is not one of the ways: it would
// let anyone relate the credentials, and a wallet has a key for each one. The
// third way of the ARF, a proof between keys, has no specification yet.
const (
	// SamePersonByPresentation trusts the wallet that presented them together.
	SamePersonByPresentation = "presentation"
	// SamePersonByAttributes compares claims that every credential has.
	SamePersonByAttributes = "attributes"
)

func samePersonBy(v session.VerificationSession) string {
	if len(v.SamePerson) > 0 {
		return SamePersonByAttributes
	}
	return SamePersonByPresentation
}

// checkSamePersonQuery refuses a session of several credentials that could not
// be answered or checked.
func checkSamePersonQuery(req CreateSessionRequest) error {
	seen := map[string]bool{}
	for _, credential := range req.Credentials {
		if credential.ID == "" || seen[credential.ID] {
			return oauth2.BadRequest(oauth2.InvalidRequest, "Each credential needs its own id")
		}
		seen[credential.ID] = true
		for _, name := range req.SamePerson {
			if !slices.Contains(credential.Claims, name) {
				return oauth2.BadRequest(oauth2.InvalidRequest, fmt.Sprintf("same_person: the credential %q does not ask for %q", credential.ID, name))
			}
		}
	}
	if len(req.SamePerson) > 0 && len(req.Credentials) < 2 {
		return oauth2.BadRequest(oauth2.InvalidRequest, "same_person needs more than one credential")
	}
	return nil
}

// checkSamePerson compares the claims of v.SamePerson in every credential. The
// error does not say the values: it goes to the wallet and to the log.
func checkSamePerson(v session.VerificationSession, claims map[string]map[string]any) error {
	for _, name := range v.SamePerson {
		var first string
		for i, cred := range v.DCQLQuery.Credentials {
			value, ok := claimAt(claims[cred.ID], name)
			if !ok {
				return errors.New("a credential does not have a claim to compare")
			}
			// In JSON: a number of an mdoc has another Go type than the same
			// number of an SD-JWT VC.
			encoded, err := json.Marshal(value)
			if err != nil {
				return errors.New("a claim to compare cannot be read")
			}
			// The holder can hide a part of an object or of a list, and with it
			// the difference. Only a single value can be compared.
			if encoded[0] == '{' || encoded[0] == '[' || string(encoded) == "null" {
				return fmt.Errorf("%q is not a single value: it cannot show that the credentials are of the same person", name)
			}
			if i == 0 {
				first = string(encoded)
			} else if first != string(encoded) {
				return fmt.Errorf("the credentials are not of the same person: %q is different", name)
			}
		}
	}
	return nil
}

// claimAt reads a claim by the name it was asked with: "address.locality" is
// inside an object in an SD-JWT VC.
func claimAt(claims map[string]any, name string) (any, bool) {
	if value, ok := claims[name]; ok {
		return value, true
	}
	var value any = claims
	for _, part := range strings.Split(name, ".") {
		object, ok := value.(map[string]any)
		if !ok {
			return nil, false
		}
		if value, ok = object[part]; !ok {
			return nil, false
		}
	}
	return value, true
}
