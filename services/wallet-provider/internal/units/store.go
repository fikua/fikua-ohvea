// Package units keeps the wallet units of this provider: who each one is (a
// passkey, no personal data), its keys, and the attestations it got.
package units

import (
	"context"
	"errors"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// Unit is one wallet unit. Its owner is a pseudonym: the provider does not know
// the person.
type Unit struct {
	ID     string
	Handle []byte // the user handle of the passkey
	// Passkey authenticates the person.
	Passkey webauthn.Credential
	// CodeHash is the SHA-256 of the code that revokes the unit without it.
	CodeHash  []byte
	CreatedAt time.Time
	LastSeen  time.Time
	// Network is a code of the network that activated the unit. The address does
	// not come out of it. Empty: not known.
	Network []byte
	// RevokedAt is zero while the unit is valid. There is no way back.
	RevokedAt    time.Time
	RevokeReason string
}

// Revoked says whether the unit is revoked.
func (u Unit) Revoked() bool { return !u.RevokedAt.IsZero() }

// Key is one key of a unit in the WSCD.
type Key struct {
	ID     string
	UnitID string
	Sealed []byte
}

// The status lists of this provider.
const (
	ListWIA = "wia" // wallet instances
	ListKA  = "ka"  // key storage of each wallet unit
)

// Attestation is a WIA or a KA that this provider signed (TS3 §2.4.2).
type Attestation struct {
	List   string
	Index  int64
	UnitID string
	At     time.Time
	// Until is the end of the promise to keep its status.
	Until   time.Time
	Revoked bool
}

// Errors of a Store.
var (
	ErrNotFound = errors.New("units: not found")
	ErrTaken    = errors.New("units: this index is taken")
	ErrRevoked  = errors.New("units: the unit is revoked")
	ErrFull     = errors.New("units: too many keys")
)

// Counts are numbers of keys: of one unit, of all of them, of the new ones
// together, and of those of the network of the unit.
type Counts struct{ Unit, All, New, Network int }

// Limits of the number of keys that one unit can reach.
type Limits struct {
	Unit, All int
	// New is the limit of all the units made after Since together. It is only for
	// one of them; zero: this unit is not new.
	New   int
	Since time.Time
	// Network is the limit of all the units of one network; zero: no limit.
	Network int
}

// Pass says whether the unit goes over a limit with more keys.
func (l Limits) Pass(c Counts, more int) bool {
	return c.Unit+more > l.Unit || c.All+more > l.All || l.New > 0 && c.New+more > l.New ||
		l.Network > 0 && c.Network+more > l.Network
}

// Store keeps the units.
type Store interface {
	CreateUnit(ctx context.Context, u Unit) error
	Unit(ctx context.Context, id string) (Unit, error)
	UnitByHandle(ctx context.Context, handle []byte) (Unit, error)
	UnitByCode(ctx context.Context, codeHash []byte) (Unit, error)
	Units(ctx context.Context) ([]Unit, error)
	// Seen writes the passkey counter and the time of the last use.
	Seen(ctx context.Context, id string, passkey webauthn.Credential, at time.Time) error
	// Revoke revokes the unit and its attestations, and destroys its keys, all
	// or nothing. It forgets the network too: a revoked unit has no more keys.
	// Revoking twice keeps the first reason.
	Revoke(ctx context.Context, id, reason string, at time.Time) error

	// AddKeys keeps new keys of one unit, all or none: ErrRevoked for a revoked
	// unit, and ErrFull when the unit or all of them would pass their limit.
	AddKeys(ctx context.Context, unitID string, keys []Key, limits Limits) error
	Keys(ctx context.Context, unitID string, ids []string) ([]Key, error)
	// CountKeys counts the keys. The new units are those made after since.
	CountKeys(ctx context.Context, unitID string, since time.Time) (Counts, error)
	// KeysByUnit is the number of keys of each unit that has some.
	KeysByUnit(ctx context.Context) (map[string]int, error)
	// DeleteKeys returns the keys that it deleted. An unknown one is not an error.
	DeleteKeys(ctx context.Context, unitID string, ids []string) ([]Key, error)

	// UnusedKeys are the keys of the units last seen before a time.
	UnusedKeys(ctx context.Context, before time.Time) ([]Key, error)

	// AddAttestation returns ErrTaken when the list has the index.
	AddAttestation(ctx context.Context, a Attestation) error
	Attestations(ctx context.Context, unitID string) ([]Attestation, error)
	// RevokedIn are the revoked indexes of a list whose status is still kept.
	RevokedIn(ctx context.Context, list string, now time.Time) ([]int64, error)
}

// Memory is a Store for tests and local runs.
type Memory struct {
	mu           sync.Mutex
	units        map[string]Unit
	keys         map[string]Key
	attestations []Attestation
}

// NewMemory returns an empty Memory.
func NewMemory() *Memory { return &Memory{units: map[string]Unit{}, keys: map[string]Key{}} }

func (m *Memory) find(is func(Unit) bool) (Unit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.units {
		if is(u) {
			return u, nil
		}
	}
	return Unit{}, ErrNotFound
}

// CreateUnit implements Store.
func (m *Memory) CreateUnit(_ context.Context, u Unit) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.units[u.ID] = u
	return nil
}

// Unit implements Store.
func (m *Memory) Unit(_ context.Context, id string) (Unit, error) {
	return m.find(func(u Unit) bool { return u.ID == id })
}

// UnitByHandle implements Store.
func (m *Memory) UnitByHandle(_ context.Context, handle []byte) (Unit, error) {
	return m.find(func(u Unit) bool { return slices.Equal(u.Handle, handle) })
}

// UnitByCode implements Store.
func (m *Memory) UnitByCode(_ context.Context, codeHash []byte) (Unit, error) {
	return m.find(func(u Unit) bool { return slices.Equal(u.CodeHash, codeHash) })
}

// Units implements Store.
func (m *Memory) Units(context.Context) ([]Unit, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.SortedFunc(maps.Values(m.units), func(a, b Unit) int { return b.CreatedAt.Compare(a.CreatedAt) }), nil
}

// Seen implements Store.
func (m *Memory) Seen(_ context.Context, id string, passkey webauthn.Credential, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.units[id]
	if !ok {
		return ErrNotFound
	}
	u.Passkey, u.LastSeen = passkey, at
	m.units[id] = u
	return nil
}

// Revoke implements Store.
func (m *Memory) Revoke(_ context.Context, id, reason string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.units[id]
	if !ok {
		return ErrNotFound
	}
	if !u.Revoked() {
		u.RevokedAt, u.RevokeReason, u.Network = at, reason, nil
		m.units[id] = u
	}
	for i := range m.attestations {
		if m.attestations[i].UnitID == id {
			m.attestations[i].Revoked = true
		}
	}
	maps.DeleteFunc(m.keys, func(_ string, k Key) bool { return k.UnitID == id })
	return nil
}

// AddKeys implements Store.
func (m *Memory) AddKeys(_ context.Context, unitID string, keys []Key, limits Limits) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.units[unitID].Revoked() {
		return ErrRevoked
	}
	if limits.Pass(m.count(unitID, limits.Since), len(keys)) {
		return ErrFull
	}
	for _, k := range keys {
		m.keys[k.ID] = k
	}
	return nil
}

// Keys implements Store.
func (m *Memory) Keys(_ context.Context, unitID string, ids []string) ([]Key, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Key, 0, len(ids))
	for _, id := range ids {
		k, ok := m.keys[id]
		if !ok || k.UnitID != unitID {
			return nil, ErrNotFound
		}
		out = append(out, k)
	}
	return out, nil
}

// CountKeys implements Store.
func (m *Memory) CountKeys(_ context.Context, unitID string, since time.Time) (Counts, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.count(unitID, since), nil
}

func (m *Memory) count(unitID string, since time.Time) Counts {
	c := Counts{All: len(m.keys)}
	network := m.units[unitID].Network
	for _, k := range m.keys {
		if k.UnitID == unitID {
			c.Unit++
		}
		if m.units[k.UnitID].CreatedAt.After(since) {
			c.New++
		}
		if len(network) > 0 && slices.Equal(m.units[k.UnitID].Network, network) {
			c.Network++
		}
	}
	return c
}

// KeysByUnit implements Store.
func (m *Memory) KeysByUnit(context.Context) (map[string]int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]int{}
	for _, k := range m.keys {
		out[k.UnitID]++
	}
	return out, nil
}

// DeleteKeys implements Store.
func (m *Memory) DeleteKeys(_ context.Context, unitID string, ids []string) ([]Key, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var deleted []Key
	for _, id := range ids {
		if k, ok := m.keys[id]; ok && k.UnitID == unitID {
			deleted = append(deleted, k)
			delete(m.keys, id)
		}
	}
	return deleted, nil
}

// UnusedKeys implements Store.
func (m *Memory) UnusedKeys(_ context.Context, before time.Time) ([]Key, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var unused []Key
	for _, k := range m.keys {
		if m.units[k.UnitID].LastSeen.Before(before) {
			unused = append(unused, k)
		}
	}
	return unused, nil
}

// AddAttestation implements Store.
func (m *Memory) AddAttestation(_ context.Context, a Attestation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, old := range m.attestations {
		if old.List == a.List && old.Index == a.Index {
			return ErrTaken
		}
	}
	// A unit can be revoked while its attestation is made.
	a.Revoked = m.units[a.UnitID].Revoked()
	m.attestations = append(m.attestations, a)
	return nil
}

// Attestations implements Store.
func (m *Memory) Attestations(_ context.Context, unitID string) ([]Attestation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(m.attestations), func(a Attestation) bool { return a.UnitID != unitID }), nil
}

// RevokedIn implements Store.
func (m *Memory) RevokedIn(_ context.Context, list string, now time.Time) ([]int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []int64
	for _, a := range m.attestations {
		if a.List == list && a.Revoked && a.Until.After(now) {
			out = append(out, a.Index)
		}
	}
	return out, nil
}
