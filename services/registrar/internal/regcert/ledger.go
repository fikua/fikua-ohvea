package regcert

import (
	"context"
	"errors"
	"slices"
	"sync"
)

// ErrFull: every index of the list was given.
var ErrFull = errors.New("regcert: the status list is full")

// Ledger gives each certificate its index of the status list. An index is
// given once: a certificate that ends and comes back gets another one.
type Ledger interface {
	// Sync makes ids the certificates in force and returns their indexes. The
	// index of a certificate that is not in ids any more ends for ever.
	Sync(ctx context.Context, ids []string) (map[string]int64, error)
}

// Memory is a Ledger for tests and local runs.
type Memory struct {
	mu    sync.Mutex
	next  int64
	given map[string]int64
}

// Sync implements Ledger.
func (m *Memory) Sync(_ context.Context, ids []string) (map[string]int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := make(map[string]int64, len(ids))
	for _, id := range slices.Sorted(slices.Values(ids)) {
		idx, ok := m.given[id]
		if !ok {
			idx = m.next
			m.next++
		}
		now[id] = idx
	}
	if m.next > ListSize {
		return nil, ErrFull
	}
	m.given = now
	out := make(map[string]int64, len(now))
	for id, idx := range now {
		out[id] = idx
	}
	return out, nil
}
