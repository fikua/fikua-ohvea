// Package register loads the register, checks it and answers queries on it.
package register

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"

	"gopkg.in/yaml.v3"

	"github.com/fikua/fikua-ohvea/services/registrar/internal/model"
)

// Registrar is the authority that keeps the register: the name and the
// organizationIdentifier of the certificate that signs the answers.
type Registrar struct {
	Name       string `yaml:"name"`
	Identifier string `yaml:"identifier"`
}

// Register is the checked content of register.yaml. It does not change:
// With returns another one.
type Register struct {
	Registrar Registrar
	// CertificateProvider signs the registration certificates.
	CertificateProvider Registrar
	uri                 string
	// parties are in the order of their identifiers: the cursors need it.
	parties []model.WalletRelyingParty
}

// Load reads raw (register.yaml) and checks it. registryURI is the public URL
// of this API: every entity carries it.
func Load(raw []byte, registryURI string) (*Register, error) {
	var file struct {
		Registrar      Registrar                  `yaml:"registrar"`
		Provider       Registrar                  `yaml:"certificateProvider"`
		RelyingParties []model.WalletRelyingParty `yaml:"relyingParties"`
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("register: parsing: %w", err)
	}
	if file.Provider.Name == "" || file.Provider.Identifier == "" {
		return nil, errors.New("register: the certificateProvider needs a name and an identifier")
	}
	return build(&Register{Registrar: file.Registrar, CertificateProvider: file.Provider, uri: registryURI}, file.RelyingParties)
}

// build returns the register of base with these parties.
func build(base *Register, parties []model.WalletRelyingParty) (*Register, error) {
	for i := range parties {
		parties[i].ProviderType = model.ProviderType
		parties[i].RegistryURI = base.uri
	}
	if err := check(base.Registrar, parties); err != nil {
		return nil, fmt.Errorf("register: %w", err)
	}
	slices.SortFunc(parties, func(a, b model.WalletRelyingParty) int { return cmp.Compare(a.ID(), b.ID()) })
	return &Register{Registrar: base.Registrar, CertificateProvider: base.CertificateProvider, uri: base.uri, parties: parties}, nil
}

// With returns the register with p in the place of the entity that has its
// identifier, or added. It refuses p when a service or an intended use that is
// registered is not in it: they end with a status, and are never deleted.
func (r *Register) With(p model.WalletRelyingParty) (*Register, error) {
	if len(p.Identifier) == 0 {
		return nil, errors.New("register: the entity has no identifier")
	}
	parties := slices.Clone(r.parties)
	at := slices.IndexFunc(parties, func(old model.WalletRelyingParty) bool { return old.ID() == p.ID() })
	if at < 0 {
		return build(r, append(parties, p))
	}
	for _, old := range parties[at].Services {
		i := slices.IndexFunc(p.Services, func(s model.Service) bool { return s.ServiceIdentifier == old.ServiceIdentifier })
		if i < 0 {
			return nil, fmt.Errorf("register: the service %q cannot be deleted, only revoked", old.ServiceIdentifier)
		}
		for _, use := range old.IntendedUses {
			if !slices.ContainsFunc(p.Services[i].IntendedUses, func(u model.IntendedUse) bool { return u.IntendedUseIdentifier == use.IntendedUseIdentifier }) {
				return nil, fmt.Errorf("register: the intended use %q cannot be deleted, only revoked", use.IntendedUseIdentifier)
			}
		}
	}
	parties[at] = p
	return build(r, parties)
}

// Parties are all the entities, in the order of their identifiers.
func (r *Register) Parties() []model.WalletRelyingParty { return slices.Clone(r.parties) }

// Live is the register that the service answers with now.
type Live struct{ current atomic.Pointer[Register] }

// NewLive starts with r.
func NewLive(r *Register) *Live {
	l := &Live{}
	l.Set(r)
	return l
}

// Now returns the current register.
func (l *Live) Now() *Register { return l.current.Load() }

// Set changes the current register.
func (l *Live) Set(r *Register) { l.current.Store(r) }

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
