package register

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/fikua/fikua-ohvea/services/registrar/internal/model"
)

// Errors of a change.
var (
	ErrNoService = errors.New("register: no such service")
	ErrRevoked   = errors.New("register: what is revoked has no way back")
)

// With returns the register with p in the place of the entity that has its
// identifier, or added. It refuses p when a service or an intended use that is
// registered is not in it, or is revoked and p brings it back: they end with a
// status, and are never deleted.
func (r *Register) With(p model.WalletRelyingParty) (*Register, error) {
	if len(p.Identifier) == 0 {
		return nil, errors.New("register: the entity has no identifier")
	}
	parties := slices.Clone(r.parties)
	at := slices.IndexFunc(parties, func(old model.WalletRelyingParty) bool { return old.ID() == p.ID() })
	if at < 0 {
		return build(r, append(parties, p))
	}
	old := parties[at]
	if !stillEnded(old.RevokedAt, p.RevokedAt) {
		return nil, fmt.Errorf("%w: the entity %s", ErrRevoked, p.ID())
	}
	for _, was := range old.Services {
		is, ok := service(p, was.ServiceIdentifier)
		if !ok {
			return nil, fmt.Errorf("register: the service %q cannot be deleted, only revoked", was.ServiceIdentifier)
		}
		if !stillEnded(was.RevokedAt, is.RevokedAt) {
			return nil, fmt.Errorf("%w: the service %q", ErrRevoked, was.ServiceIdentifier)
		}
		for _, use := range was.IntendedUses {
			now, ok := intendedUse(is, use.IntendedUseIdentifier)
			if !ok {
				return nil, fmt.Errorf("register: the intended use %q cannot be deleted, only revoked", use.IntendedUseIdentifier)
			}
			if !stillEnded(use.RevokedAt, now.RevokedAt) {
				return nil, fmt.Errorf("%w: the intended use %q", ErrRevoked, use.IntendedUseIdentifier)
			}
		}
	}
	parties[at] = p
	return build(r, parties)
}

// WithStatus returns the register with another status of a service since at, or
// since the service exists when that is later.
func (r *Register) WithStatus(identifier, serviceIdentifier, status string, at time.Time) (*Register, error) {
	parties := slices.Clone(r.parties)
	i := slices.IndexFunc(parties, func(p model.WalletRelyingParty) bool { return p.HasIdentifier(identifier) })
	if i < 0 {
		return nil, ErrNoService
	}
	services := slices.Clone(parties[i].Services)
	j := slices.IndexFunc(services, func(s model.Service) bool { return s.ServiceIdentifier == serviceIdentifier })
	if j < 0 {
		return nil, ErrNoService
	}
	s := &services[j]
	if s.Status == model.StatusRevoked {
		return nil, ErrRevoked
	}
	at = latest(at, s.CreatedAt)
	s.Status, s.SuspendedAt = status, nil
	switch status {
	case model.StatusSuspended:
		s.SuspendedAt = &at
	case model.StatusRevoked:
		s.RevokedAt = &at
	}
	parties[i].Services = services
	return build(r, parties)
}

// WithEnds returns the register where the intended uses that ended in p are
// ended too. The rest of p is not used, and an entity that is not registered
// has nothing to end.
func (r *Register) WithEnds(p model.WalletRelyingParty) (*Register, error) {
	parties := slices.Clone(r.parties)
	i := slices.IndexFunc(parties, func(is model.WalletRelyingParty) bool { return is.HasIdentifier(p.ID()) })
	if i < 0 {
		return r, nil
	}
	parties[i].Services = slices.Clone(parties[i].Services)
	for j := range parties[i].Services {
		s := &parties[i].Services[j]
		was, _ := service(p, s.ServiceIdentifier)
		s.IntendedUses = slices.Clone(s.IntendedUses)
		for k := range s.IntendedUses {
			u := &s.IntendedUses[k]
			before, _ := intendedUse(was, u.IntendedUseIdentifier)
			if before.RevokedAt != nil && (u.RevokedAt == nil || u.RevokedAt.After(*before.RevokedAt)) {
				end := latest(*before.RevokedAt, u.CreatedAt)
				u.RevokedAt = &end
			}
		}
	}
	return build(r, parties)
}

func latest(a, b time.Time) time.Time {
	if a.Before(b) {
		return b
	}
	return a
}

// Applied returns what the register would keep of p, that an applicant sends.
// The applicant chooses the data. The registrar sets the status and the dates:
// what is registered keeps its own, and what is new starts at now. The one end
// that an applicant can ask for is that of an intended use.
func (r *Register) Applied(p model.WalletRelyingParty, now time.Time) model.WalletRelyingParty {
	var old model.WalletRelyingParty
	if len(p.Identifier) > 0 {
		old, _ = r.Party(p.ID())
	}
	p.CreatedAt, p.RevokedAt = since(old.CreatedAt, now), old.RevokedAt
	p.Services = slices.Clone(p.Services)
	for i := range p.Services {
		s := &p.Services[i]
		was, ok := service(old, s.ServiceIdentifier)
		if !ok {
			was = model.Service{Status: model.StatusActive}
		}
		s.Status, s.CreatedAt, s.SuspendedAt, s.RevokedAt = was.Status, since(was.CreatedAt, now), was.SuspendedAt, was.RevokedAt
		s.IntendedUses = slices.Clone(s.IntendedUses)
		for j := range s.IntendedUses {
			u := &s.IntendedUses[j]
			before, _ := intendedUse(was, u.IntendedUseIdentifier)
			ends := u.RevokedAt != nil
			u.CreatedAt, u.RevokedAt = since(before.CreatedAt, now), before.RevokedAt
			if ends && u.RevokedAt == nil {
				u.RevokedAt = &now
			}
		}
	}
	return p
}

func since(registered, now time.Time) time.Time {
	if registered.IsZero() {
		return now
	}
	return registered
}

// stillEnded: what ended at was has the same end.
func stillEnded(was, is *time.Time) bool { return was == nil || (is != nil && is.Equal(*was)) }

func service(p model.WalletRelyingParty, id string) (model.Service, bool) {
	i := slices.IndexFunc(p.Services, func(s model.Service) bool { return s.ServiceIdentifier == id })
	if i < 0 {
		return model.Service{}, false
	}
	return p.Services[i], true
}

func intendedUse(s model.Service, id string) (model.IntendedUse, bool) {
	i := slices.IndexFunc(s.IntendedUses, func(u model.IntendedUse) bool { return u.IntendedUseIdentifier == id })
	if i < 0 {
		return model.IntendedUse{}, false
	}
	return s.IntendedUses[i], true
}
