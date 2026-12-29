// Package store keeps the issued versions of every list.
package store

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"
)

// ErrNotFound means the list or the version does not exist.
var ErrNotFound = errors.New("store: not found")

// ErrConflict means a version with that sequence number exists, or the number
// is not the next one.
var ErrConflict = errors.New("store: sequence number conflict")

// Version is one issued version of a list.
type Version struct {
	List        string
	Sequence    int
	IssuedAt    time.Time
	NextUpdate  time.Time
	ContentHash string
	// StatusDates are when each change of status was published (model.StatusDates).
	StatusDates map[string]time.Time
	JSON        []byte // the unsigned LoTE, as signed
	JWS         []byte // the compact JAdES
}

// Store is the persistence of issued versions. Versions are never changed or
// removed.
type Store interface {
	// Latest returns the version with the highest sequence number.
	Latest(ctx context.Context, list string) (Version, error)
	// Get returns one version.
	Get(ctx context.Context, list string, sequence int) (Version, error)
	// History returns the versions of a list, oldest first, without their
	// bodies (JSON and JWS are nil).
	History(ctx context.Context, list string) ([]Version, error)
	// Add stores a new version: its sequence number must be 1 for a new list
	// and the latest plus one otherwise.
	Add(ctx context.Context, v Version) error
	// Ping checks the store works.
	Ping(ctx context.Context) error
}

// StatusDates are the dates of every version of a list, the first of each
// change. A version of a program that did not keep them has none.
func StatusDates(ctx context.Context, s Store, list string) (map[string]time.Time, error) {
	versions, err := s.History(ctx, list)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	dates := map[string]time.Time{}
	for _, v := range versions {
		for change, at := range v.StatusDates {
			if _, ok := dates[change]; !ok {
				dates[change] = at
			}
		}
	}
	return dates, nil
}

// Memory is a Store in memory, for tests and local runs: it is lost on exit.
type Memory struct {
	mu       sync.Mutex
	versions map[string][]Version
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory { return &Memory{versions: map[string][]Version{}} }

// Latest implements Store.
func (m *Memory) Latest(_ context.Context, list string) (Version, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	vs := m.versions[list]
	if len(vs) == 0 {
		return Version{}, ErrNotFound
	}
	return vs[len(vs)-1], nil
}

// Get implements Store.
func (m *Memory) Get(_ context.Context, list string, sequence int) (Version, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	vs := m.versions[list]
	if sequence < 1 || sequence > len(vs) {
		return Version{}, ErrNotFound
	}
	return vs[sequence-1], nil
}

// History implements Store.
func (m *Memory) History(_ context.Context, list string) ([]Version, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	vs := m.versions[list]
	if len(vs) == 0 {
		return nil, ErrNotFound
	}
	out := make([]Version, len(vs))
	for i, v := range vs {
		v.JSON, v.JWS = nil, nil
		out[i] = v
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Sequence < out[j].Sequence })
	return out, nil
}

// Add implements Store.
func (m *Memory) Add(_ context.Context, v Version) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if v.Sequence != len(m.versions[v.List])+1 {
		return ErrConflict
	}
	m.versions[v.List] = append(m.versions[v.List], v)
	return nil
}

// Ping implements Store.
func (m *Memory) Ping(context.Context) error { return nil }
