// Package disclosure holds the embedded disclosure policies of the attestations
// of this issuer (ETSI TS 119 472-3 §4.2.5, ARF 3.0 Topic 43): who the issuer
// says that may see an attestation. The wallet evaluates the policy and tells
// the person, who decides.
//
// ETSI defines the contents and no JSON names. The names here are of Ohvea.
package disclosure

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// PathPrefix is where the issuer explains its policies to a person.
const PathPrefix = "/disclosure-policies/"

// Policy is an embedded disclosure policy. Without any of the three lists, it
// has no restrictions.
type Policy struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	Authority   string `json:"authority"`
	// InfoURI is a page that explains the policy to a person.
	InfoURI string `json:"info_uri"`
	// NoRestrictions says that everybody may ask for the attestation.
	NoRestrictions bool           `json:"no_restrictions,omitempty"`
	RelyingParties []RelyingParty `json:"authorized_relying_parties,omitempty"`
	Entitlements   []string       `json:"authorized_entitlements,omitempty"`
	Roots          []Root         `json:"roots_of_trust,omitempty"`
}

// RelyingParty is a service of a relying party, as in its registration
// certificate (EDP_02).
type RelyingParty struct {
	Identifier string `json:"identifier"`
	Service    string `json:"service"`
	Name       string `json:"name"`
}

// Root is a certificate of the chain that signs registration certificates
// (EDP_03).
type Root struct {
	Issuer string `json:"issuer"`
	Serial string `json:"serial_number"`
}

//go:embed policies.json
var sandbox []byte

// Policies are the policies by scheme id.
type Policies map[string]*Policy

// Load reads the policies of file, or the ones of the sandbox when it is empty.
// The key of each one is the scheme id, and its id is the last part of its URI.
func Load(file, baseURL string) (Policies, error) {
	data := sandbox
	if file != "" {
		var err error
		if data, err = os.ReadFile(file); err != nil {
			return nil, err
		}
	}
	var policies Policies
	if err := json.Unmarshal(data, &policies); err != nil {
		return nil, err
	}
	for scheme, p := range policies {
		if err := p.check(); err != nil {
			return nil, fmt.Errorf("policy of %s: %w", scheme, err)
		}
		p.ID = baseURL + PathPrefix + p.ID
		p.InfoURI = p.ID
	}
	return policies, nil
}

func (p *Policy) check() error {
	if p == nil {
		return errors.New("it is empty")
	}
	restricted := len(p.RelyingParties)+len(p.Entitlements)+len(p.Roots) > 0
	switch {
	case p.ID == "" || strings.ContainsAny(p.ID, "/?#% ") || p.Description == "":
		return errors.New("it needs an id for its URI and a description")
	case restricted == p.NoRestrictions:
		return errors.New("it needs restrictions, or no_restrictions, and not both")
	}
	for _, rp := range p.RelyingParties {
		if rp.Identifier == "" || rp.Service == "" {
			return errors.New("a relying party needs its identifier and its service")
		}
	}
	return nil
}

// ByName returns the policy whose URI ends in name.
func (p Policies) ByName(name string) (*Policy, bool) {
	for _, policy := range p {
		if strings.HasSuffix(policy.ID, PathPrefix+name) {
			return policy, true
		}
	}
	return nil, false
}
