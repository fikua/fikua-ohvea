// Package register loads the register, checks it and answers queries on it.
package register

import (
	"bytes"
	"cmp"
	"fmt"
	"slices"

	"gopkg.in/yaml.v3"

	"github.com/fikua/fikua-ohvea/services/registrar/internal/model"
)

// Registrar is the authority that keeps the register: the name and the
// organizationIdentifier of the certificate that signs the answers.
type Registrar struct {
	Name       string `yaml:"name"`
	Identifier string `yaml:"identifier"`
}

// Register is the checked content of register.yaml. It does not change
// while the service runs.
type Register struct {
	Registrar Registrar
	// parties are in the order of their identifiers: the cursors need it.
	parties []model.WalletRelyingParty
}

// Load reads raw (register.yaml) and checks it. registryURI is the public URL
// of this API: every entity carries it.
func Load(raw []byte, registryURI string) (*Register, error) {
	var file struct {
		Registrar      Registrar                  `yaml:"registrar"`
		RelyingParties []model.WalletRelyingParty `yaml:"relyingParties"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("register: parsing: %w", err)
	}
	for i := range file.RelyingParties {
		file.RelyingParties[i].ProviderType = model.ProviderType
		file.RelyingParties[i].RegistryURI = registryURI
	}
	if err := check(file.Registrar, file.RelyingParties); err != nil {
		return nil, fmt.Errorf("register: %w", err)
	}
	slices.SortFunc(file.RelyingParties, func(a, b model.WalletRelyingParty) int { return cmp.Compare(a.ID(), b.ID()) })
	return &Register{Registrar: file.Registrar, parties: file.RelyingParties}, nil
}

// Len is the number of registered entities.
func (r *Register) Len() int { return len(r.parties) }

// Party returns the entity that has this identifier.
func (r *Register) Party(identifier string) (model.WalletRelyingParty, bool) {
	for _, p := range r.parties {
		if p.HasIdentifier(identifier) {
			return p, true
		}
	}
	return model.WalletRelyingParty{}, false
}

// Service returns the entity with only that service.
func (r *Register) Service(identifier, serviceIdentifier string) (model.WalletRelyingParty, bool) {
	p, ok := r.Party(identifier)
	if !ok {
		return model.WalletRelyingParty{}, false
	}
	for _, s := range p.Services {
		if s.ServiceIdentifier == serviceIdentifier {
			return p.WithServices(s), true
		}
	}
	return model.WalletRelyingParty{}, false
}
