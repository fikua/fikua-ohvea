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
	// Identifiers are all those of the entity, when a service gets a status: a pull
	// request can take the entity out of register.yaml later.
	Identifiers []string `json:"identifiers,omitempty"`
	Entity      *Entity  `json:"entity,omitempty"`
	Service     string   `json:"service,omitempty"`
	Status      string   `json:"status,omitempty"`
	// Lifts is the suspendedAt of register.yaml that an activation ends. Another
	// suspension of the file is a later decision, and stays.
	Lifts *time.Time `json:"lifts,omitempty"`
}

// Entity is a relying party with the address that is never published.
type Entity struct {
	model.WalletRelyingParty
	PostalAddress []string `json:"postalAddress,omitempty"`
}

func (e Entity) identifiers() []string { return identifiers(e.WalletRelyingParty) }

func identifiers(p model.WalletRelyingParty) []string {
	out := make([]string, len(p.Identifier))
	for i, id := range p.Identifier {
		out[i] = id.Identifier
	}
	return out
}

func (e Entity) party() model.WalletRelyingParty {
	p := e.WalletRelyingParty
	p.PostalAddress = e.PostalAddress
	return p
}

// Store keeps the entries in order.
type Store interface {
	// Append writes e. After ErrUnknown, the entry that it returns has its ID, and
	// Append of that one writes it if it is not there: never twice. After another
	// error, the entry is not in the log.
	Append(ctx context.Context, e Entry) (Entry, error)
	All(ctx context.Context) ([]Entry, error)
}

// Errors of Desk.
var (
	ErrNotFound = errors.New("changes: no such application or entity")
	ErrDecided  = errors.New("changes: the application has its decision")
	ErrStale    = errors.New("changes: the entity changed after this application, which has to be sent again")
	ErrFile     = errors.New("changes: this entity is in register.yaml: its data change with a pull request")
	ErrHeld     = errors.New("changes: an earlier change of this entity does not fit register.yaml and is not used: an operator has to solve it with a pull request first")
	ErrStore    = errors.New("changes: the log is not available")
	ErrUnknown  = errors.New("changes: the log did not answer, and the change can be in it")
)

// Desk changes the register and writes each change down.
type Desk struct {
	mu    sync.Mutex // one change at a time
	store Store
	file  *register.Register // the register at start, before the changes
	live  *register.Live
	now   func() time.Time
	// certify gives the certificates of the register of now their indexes. It is
	// called after each change, so that a certificate that ends is revoked also
	// when nobody asks for the certificates meanwhile.
	certify func(context.Context) error
	// held are the entities with something in the log that is not in the register,
	// by service ("" for their data): what ended, or a version that comes back
	// when the file changes. A new application would hide it.
	held map[string]map[string]bool
	// owners are the entities of the log that have or had each identifier. The
	// key of held is only the first one of an entity.
	owners map[string]map[string]bool
	// unsure is the change that can be in the log and is not in the register.
	// There is no other change before it is solved.
	unsure *unsure
}

// unsure is an entry of ErrUnknown, and the register with it.
type unsure struct {
	entry Entry
	reg   *register.Register
}

// solveEvery is the time between two attempts to solve an unsure change.
const solveEvery = 10 * time.Second

// Open applies the changes of store to the register of live, which is that of
// register.yaml. The file is the source of the data of its entities, and the log
// of those that it does not have. A status and an end of the log apply to both.
//
// An entry that does not fit the file is not used, and is an error in the
// service log. It never stops the start: the log cannot be corrected, and the
// status list has to be available.
func Open(ctx context.Context, store Store, live *register.Live, now func() time.Time, certify func(context.Context) error) (*Desk, error) {
	entries, err := store.All(ctx)
	if err != nil {
		return nil, err
	}
	d := &Desk{store: store, file: live.Now(), live: live, now: now, certify: certify, held: map[string]map[string]bool{}, owners: map[string]map[string]bool{}}
	reg := d.file
	for _, e := range entries {
		if e.Kind == Changed {
			d.own(e.Identifier, e.Entity.identifiers())
		}
		d.own(e.Identifier, e.Identifiers)
		next, err := d.replay(reg, e)
		if err != nil {
			slog.Error("an entry of the log does not fit register.yaml and is not used", "entry", e.ID, "kind", e.Kind, "identifier", e.Identifier, "service", e.Service, "error", err)
			d.hold(e)
			// What it ended is still ended.
			if e.Entity == nil {
				continue
			}
			if next, err = reg.WithEnds(e.Entity.party()); err != nil {
				continue
			}
		}
		reg = next
	}
	live.Set(reg)
	d.certified(ctx)
	return d, nil
}

// own notes the identifiers of the entity whose first one is owner.
func (d *Desk) own(owner string, identifiers []string) {
	for _, id := range append([]string{owner}, identifiers...) {
		if d.owners[id] == nil {
			d.owners[id] = map[string]bool{}
		}
		d.owners[id][owner] = true
	}
}

// isHeld says whether an entity with that identifier, now or before, is held.
func (d *Desk) isHeld(identifier string) bool {
	for owner := range d.owners[identifier] {
		for _, held := range d.held[owner] {
			if held {
				return true
			}
		}
	}
	return false
}

// hold notes that e is not used. A service that the log leaves active holds nothing.
func (d *Desk) hold(e Entry) {
	if d.held[e.Identifier] == nil {
		d.held[e.Identifier] = map[string]bool{}
	}
	d.held[e.Identifier][e.Service] = e.Status != model.StatusActive
}

// replay returns reg after e.
func (d *Desk) replay(reg *register.Register, e Entry) (*register.Register, error) {
	switch e.Kind {
	case Changed:
		if _, ok := d.file.Party(e.Identifier); ok {
			slog.Warn("the entity is in register.yaml now: only the ends of the log are used", "entry", e.ID, "identifier", e.Identifier)
			return reg.WithEnds(e.Entity.party())
		}
		return reg.With(e.Entity.party())
	case Status:
		status, at := e.Status, e.At
		if since := d.suspendedInFile(e.Identifier, e.Service); status == model.StatusActive && since != nil && (e.Lifts == nil || !e.Lifts.Equal(*since)) {
			slog.Warn("register.yaml suspends a service that an operator activated before: it stays suspended", "entry", e.ID, "identifier", e.Identifier, "service", e.Service)
			status, at = model.StatusSuspended, *since
		}
		next, err := reg.WithStatus(e.Identifier, e.Service, status, at)
		if errors.Is(err, register.ErrRevoked) {
			return reg, nil // it already has its end
		}
		return next, err
	}
	return reg, nil
}

// suspendedInFile is when register.yaml suspends the service. It is nil when it does not.
func (d *Desk) suspendedInFile(identifier, service string) *time.Time {
	p, ok := d.file.Service(identifier, service)
	if !ok || p.Services[0].Status != model.StatusSuspended {
		return nil
	}
	return p.Services[0].SuspendedAt
}

func (d *Desk) certified(ctx context.Context) {
	if err := d.certify(ctx); err != nil {
		slog.Error("the certificates do not follow the register yet", "error", err)
	}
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
		if d.isHeld(id.Identifier) {
			return Entity{}, nil, ErrHeld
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
	if err := d.solve(ctx); err != nil {
		return err
	}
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
	if err := d.ready(ctx); err != nil {
		return err
	}
	return d.change(ctx, reg, Entry{At: d.now().UTC(), Kind: Changed, Application: id, Actor: actor, Reason: reason, Identifier: entity.ID(), Entity: &entity})
}

// SetStatus suspends, revokes or activates a service. A revoked one stays so.
func (d *Desk) SetStatus(ctx context.Context, identifier, service, status, actor, reason string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.solve(ctx); err != nil {
		return err
	}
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
	e := Entry{At: at, Kind: Status, Actor: actor, Reason: reason, Identifier: p.ID(), Identifiers: identifiers(p), Service: service, Status: status}
	if status == model.StatusActive {
		if err := d.ready(ctx); err != nil {
			return err
		}
		e.Lifts = d.suspendedInFile(identifier, service)
	}
	return d.change(ctx, reg, e)
}

// ready makes sure that what ended before is revoked, before a change that can
// bring back a certificate with the same content. A suspension goes on without it.
func (d *Desk) ready(ctx context.Context) error {
	if err := d.certify(ctx); err != nil {
		return fmt.Errorf("%w: %w", ErrStore, err)
	}
	return nil
}

// change writes the entry and then changes the register to reg. The caller holds mu.
func (d *Desk) change(ctx context.Context, reg *register.Register, e Entry) error {
	kept, err := d.store.Append(ctx, e)
	if errors.Is(err, ErrUnknown) {
		d.unsure = &unsure{entry: kept, reg: reg}
		slog.Error("it is not known whether the log has a change: it is written again later", append(kept.attrs(), "error", err)...)
		d.solveLater()
	}
	if err != nil {
		return err
	}
	d.set(ctx, reg)
	return nil
}

func (d *Desk) set(ctx context.Context, reg *register.Register) {
	d.live.Set(reg)
	d.certified(context.WithoutCancel(ctx))
}

// solve ends the unsure change, if there is one: the operator decided it, so it
// is written if it is not in the log, and the register has it. The caller holds mu.
func (d *Desk) solve(ctx context.Context) error {
	if d.unsure == nil {
		return nil
	}
	entry, reg := d.unsure.entry, d.unsure.reg
	_, err := d.store.Append(ctx, entry)
	if errors.Is(err, ErrUnknown) {
		slog.Error("a change is not solved yet", append(entry.attrs(), "error", err)...)
		return fmt.Errorf("%w: the change before this one is not solved", ErrStore)
	}
	d.unsure = nil
	if err != nil { // waiting for it would stop every other change
		slog.Error("the log refused a change: it is not kept, and an operator has to send it again", append(entry.attrs(), "error", err)...)
		return nil
	}
	slog.Warn("a change is solved: the log and the register have it", entry.attrs()...)
	d.set(ctx, reg)
	return nil
}

// attrs name an entry in the service log.
func (e Entry) attrs() []any {
	return []any{"entry", e.ID, "kind", e.Kind, "identifier", e.Identifier, "service", e.Service, "status", e.Status}
}

// solveLater solves the unsure change when nobody asks for another one: it can be
// a revocation.
func (d *Desk) solveLater() {
	time.AfterFunc(solveEvery, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		if err := d.solve(context.Background()); err != nil {
			d.solveLater()
		}
	})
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
	if e.ID > 0 && e.ID <= int64(len(m.entries)) {
		return e, nil
	}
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
