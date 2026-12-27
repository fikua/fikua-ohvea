// Package changes keeps what happens to the register after the file it starts
// with: the applications of the entities and every change that an operator
// makes. Nothing is ever deleted: CIR (EU) 2025/848, article 10, asks to keep
// it for 10 years.
package changes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/fikua/fikua-ohvea/services/registrar/internal/model"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
)

// Kinds of entry.
const (
	Applied  = "application" // an entity asks to be registered, or to change
	Rejected = "rejection"   // an operator refuses the application
	Changed  = "change"      // the entity is now as the entry says
)

// Entry is one line of the log.
type Entry struct {
	ID          int64     `json:"id"`
	At          time.Time `json:"at"`
	Kind        string    `json:"kind"`
	Application string    `json:"application,omitempty"`
	Actor       string    `json:"actor"`
	Reason      string    `json:"reason,omitempty"`
	Identifier  string    `json:"identifier"`
	Entity      *Entity   `json:"entity,omitempty"`
}

// Entity is a relying party with the address that is never published.
type Entity struct {
	model.WalletRelyingParty
	PostalAddress []string `json:"postalAddress,omitempty"`
}

func (e Entity) party() model.WalletRelyingParty {
	p := e.WalletRelyingParty
	p.PostalAddress = e.PostalAddress
	return p
}

// Store keeps the entries in order.
type Store interface {
	Append(ctx context.Context, e Entry) (Entry, error)
	All(ctx context.Context) ([]Entry, error)
}

// Errors of Desk.
var (
	ErrNotFound = errors.New("changes: no such application or entity")
	ErrDecided  = errors.New("changes: the application has its decision")
	ErrStore    = errors.New("changes: the log is not available")
)

// Desk changes the register and writes each change down.
type Desk struct {
	mu    sync.Mutex // one change at a time
	store Store
	live  *register.Live
	now   func() time.Time
}

// Open applies the changes of store to the register of live.
func Open(ctx context.Context, store Store, live *register.Live, now func() time.Time) (*Desk, error) {
	entries, err := store.All(ctx)
	if err != nil {
		return nil, err
	}
	reg := live.Now()
	for _, e := range entries {
		if e.Kind != Changed {
			continue
		}
		if reg, err = reg.With(e.Entity.party()); err != nil {
			return nil, fmt.Errorf("changes: entry %d: %w", e.ID, err)
		}
	}
	live.Set(reg)
	return &Desk{store: store, live: live, now: now}, nil
}

// Apply keeps an application. The entity must already be correct: the operator
// decides whether it is true, not whether it is well written.
func (d *Desk) Apply(ctx context.Context, id string, entity Entity) error {
	if _, err := d.live.Now().With(entity.party()); err != nil {
		return err
	}
	_, err := d.store.Append(ctx, Entry{At: d.now().UTC(), Kind: Applied, Application: id, Actor: "applicant", Identifier: entity.ID(), Entity: &entity})
	return err
}

// State of an application: pending, approved or rejected, with the reason.
func (d *Desk) State(ctx context.Context, id string) (state, reason string, err error) {
	entries, err := d.store.All(ctx)
	if err != nil {
		return "", "", err
	}
	_, state, reason, err = find(entries, id)
	return state, reason, err
}

func find(entries []Entry, id string) (application Entry, state, reason string, err error) {
	for _, e := range entries {
		if id == "" || e.Application != id {
			continue
		}
		switch e.Kind {
		case Applied:
			application, state = e, "pending"
		case Changed:
			state, reason = "approved", e.Reason
		case Rejected:
			state, reason = "rejected", e.Reason
		}
	}
	if state == "" {
		return Entry{}, "", "", ErrNotFound
	}
	return application, state, reason, nil
}

// Decide approves or rejects an application.
func (d *Desk) Decide(ctx context.Context, id string, approve bool, actor, reason string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	entries, err := d.store.All(ctx)
	if err != nil {
		return err
	}
	application, state, _, err := find(entries, id)
	if err != nil {
		return err
	}
	if state != "pending" {
		return ErrDecided
	}
	if approve {
		return d.change(ctx, Entry{Application: id, Actor: actor, Reason: reason, Entity: application.Entity})
	}
	_, err = d.store.Append(ctx, Entry{At: d.now().UTC(), Kind: Rejected, Application: id, Actor: actor, Reason: reason, Identifier: application.Identifier})
	return err
}

// SetStatus suspends, revokes or activates a service. A revoked one stays so.
func (d *Desk) SetStatus(ctx context.Context, identifier, service, status, actor, reason string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	p, ok := d.live.Now().Party(identifier)
	if !ok {
		return ErrNotFound
	}
	entity, err := clone(p)
	if err != nil {
		return err
	}
	now := d.now().UTC().Truncate(time.Second)
	for i := range entity.Services {
		s := &entity.Services[i]
		if s.ServiceIdentifier != service {
			continue
		}
		if s.Status == model.StatusRevoked {
			return errors.New("changes: the service is revoked, and that has no way back")
		}
		s.Status, s.SuspendedAt = status, nil
		switch status {
		case model.StatusSuspended:
			s.SuspendedAt = &now
		case model.StatusRevoked:
			s.RevokedAt = &now
		}
		return d.change(ctx, Entry{Actor: actor, Reason: reason, Entity: &entity})
	}
	return ErrNotFound
}

// change writes the entry and then changes the register. The caller holds mu.
func (d *Desk) change(ctx context.Context, e Entry) error {
	reg, err := d.live.Now().With(e.Entity.party())
	if err != nil {
		return err
	}
	e.At, e.Kind, e.Identifier = d.now().UTC(), Changed, e.Entity.ID()
	if _, err := d.store.Append(ctx, e); err != nil {
		return err
	}
	d.live.Set(reg)
	return nil
}

// Log returns every entry.
func (d *Desk) Log(ctx context.Context) ([]Entry, error) { return d.store.All(ctx) }

// clone copies p, so that a change does not touch the register in use.
func clone(p model.WalletRelyingParty) (Entity, error) {
	raw, err := json.Marshal(Entity{WalletRelyingParty: p, PostalAddress: p.PostalAddress})
	if err != nil {
		return Entity{}, err
	}
	var out Entity
	return out, json.Unmarshal(raw, &out)
}

// Memory is a Store for tests and local runs.
type Memory struct {
	mu      sync.Mutex
	entries []Entry
}

// Append implements Store.
func (m *Memory) Append(_ context.Context, e Entry) (Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e.ID = int64(len(m.entries) + 1)
	m.entries = append(m.entries, e)
	return e, nil
}

// All implements Store.
func (m *Memory) All(context.Context) ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Entry(nil), m.entries...), nil
}
