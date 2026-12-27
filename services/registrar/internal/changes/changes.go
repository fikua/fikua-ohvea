// Package changes keeps what happens to the register after the file it starts
// with: the applications of the entities and every change that an operator
// makes. Nothing is ever deleted: CIR (EU) 2025/848, article 10, asks to keep
// it for 10 years.
package changes

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	Status   = "status"      // a service has another status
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
	Service     string    `json:"service,omitempty"`
	Status      string    `json:"status,omitempty"`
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
	ErrStale    = errors.New("changes: the entity changed after this application, which has to be sent again")
	ErrFile     = errors.New("changes: this entity is in register.yaml: its data change with a pull request")
	ErrStore    = errors.New("changes: the log is not available")
)

// Desk changes the register and writes each change down.
type Desk struct {
	mu    sync.Mutex // one change at a time
	store Store
	file  *register.Register // the register at start, before the changes
	live  *register.Live
	now   func() time.Time
}

// Open applies the changes of store to the register of live, which is that of
// register.yaml. The file is the source of the data of its entities, and the log
// of those that it does not have. A status of the log applies to both.
func Open(ctx context.Context, store Store, live *register.Live, now func() time.Time) (*Desk, error) {
	entries, err := store.All(ctx)
	if err != nil {
		return nil, err
	}
	file := live.Now()
	reg := file
	for _, e := range entries {
		next := reg
		switch e.Kind {
		case Changed:
			if _, ok := file.Party(e.Identifier); ok {
				slog.Warn("the entity is in register.yaml now: its data of the log are not used", "entry", e.ID, "identifier", e.Identifier)
				continue
			}
			next, err = reg.With(e.Entity.party())
		case Status:
			next, err = reg.WithStatus(e.Identifier, e.Service, e.Status, e.At)
			if errors.Is(err, register.ErrRevoked) || errors.Is(err, register.ErrNoService) {
				// The file revoked it, or does not have it any more: there is nothing to end.
				slog.Warn("a status of the log is not used", "entry", e.ID, "identifier", e.Identifier, "service", e.Service, "error", err)
				continue
			}
		}
		if err != nil {
			return nil, fmt.Errorf("changes: entry %d: %w", e.ID, err)
		}
		reg = next
	}
	live.Set(reg)
	return &Desk{store: store, file: file, live: live, now: now}, nil
}

// Apply keeps an application. The entity must already be correct: the operator
// decides whether it is true, not whether it is well written.
func (d *Desk) Apply(ctx context.Context, id string, entity Entity) error {
	if _, _, err := d.applied(entity); err != nil {
		return err
	}
	_, err := d.store.Append(ctx, Entry{At: d.now().UTC(), Kind: Applied, Application: id, Actor: "applicant", Identifier: entity.ID(), Entity: &entity})
	return err
}

// applied returns the entity as the register would keep it now, and that register.
func (d *Desk) applied(entity Entity) (Entity, *register.Register, error) {
	for _, id := range entity.Identifier {
		if _, ok := d.file.Party(id.Identifier); ok {
			return Entity{}, nil, ErrFile
		}
	}
	now := d.live.Now()
	entity.WalletRelyingParty = now.Applied(entity.WalletRelyingParty, d.today())
	reg, err := now.With(entity.party())
	return entity, reg, err
}

// today is now as the register writes its dates.
func (d *Desk) today() time.Time { return d.now().UTC().Truncate(time.Second) }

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
	if !approve {
		_, err = d.store.Append(ctx, Entry{At: d.now().UTC(), Kind: Rejected, Application: id, Actor: actor, Reason: reason, Identifier: application.Identifier})
		return err
	}
	// The operator decides on what they read: a later change or status makes it old.
	for _, e := range entries {
		if e.ID > application.ID && e.Identifier == application.Identifier && (e.Kind == Changed || e.Kind == Status) {
			return ErrStale
		}
	}
	entity, reg, err := d.applied(*application.Entity)
	if err != nil {
		return err
	}
	return d.change(ctx, reg, Entry{At: d.now().UTC(), Kind: Changed, Application: id, Actor: actor, Reason: reason, Identifier: entity.ID(), Entity: &entity})
}

// SetStatus suspends, revokes or activates a service. A revoked one stays so.
func (d *Desk) SetStatus(ctx context.Context, identifier, service, status, actor, reason string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	p, ok := d.live.Now().Party(identifier)
	if !ok {
		return ErrNotFound
	}
	at := d.today()
	reg, err := d.live.Now().WithStatus(identifier, service, status, at)
	if errors.Is(err, register.ErrNoService) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return d.change(ctx, reg, Entry{At: at, Kind: Status, Actor: actor, Reason: reason, Identifier: p.ID(), Service: service, Status: status})
}

// change writes the entry and then changes the register to reg. The caller holds mu.
func (d *Desk) change(ctx context.Context, reg *register.Register, e Entry) error {
	if _, err := d.store.Append(ctx, e); err != nil {
		return err
	}
	d.live.Set(reg)
	return nil
}

// Log returns every entry.
func (d *Desk) Log(ctx context.Context) ([]Entry, error) { return d.store.All(ctx) }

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
