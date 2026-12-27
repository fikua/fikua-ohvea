package statuslistcheck

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

const (
	// MaxAge is how long a list is used without reading it again, also when its
	// ttl is longer. It is the longest time that a revoked credential is still
	// accepted (ARF 3.0 VCR_15 asks to choose it).
	MaxAge = 5 * time.Minute

	// Limits of the memory for the lists: 16 MiB, and their certificates. A
	// longer list is read each time.
	maxCachedLists    = 16
	maxCachedListSize = 1 << 20
	// Each one takes some 60 bytes.
	maxCachedIdentifiers = 16 << 10
)

var lists cache

// cache has the lists that were read, by form and URI. The zero value is empty.
type cache struct {
	mu    sync.Mutex
	lists map[string]statusList
}

var errOutOfRange = errors.New("statuslistcheck: the index is out of the list")

func (c *cache) status(ctx context.Context, client *http.Client, uri string, idx int64, trusted SignerCheck, now time.Time) (uint8, error) {
	return c.look(ctx, client, jwtStatus, uri, trusted, now, func(l statusList) (uint8, error) { return l.at(idx) })
}

// look reads the status of a credential with find, in the copy of the list or
// in the list.
func (c *cache) look(ctx context.Context, client *http.Client, f form, uri string, trusted SignerCheck, now time.Time, find func(statusList) (uint8, error)) (uint8, error) {
	key := f.accept + " " + uri // the same address can have a JWT and a CWT
	c.mu.Lock()
	list, ok := c.lists[key]
	c.mu.Unlock()
	if ok && now.Before(list.until) && trusted(list.chain) == nil {
		status, err := find(list)
		if !errors.Is(err, errOutOfRange) {
			return status, err
		}
		// A credential newer than this copy of a list that grows.
	}
	list, err := download(ctx, client, f, uri, trusted, now)
	if err != nil {
		return 0, err
	}
	c.keep(key, list, now)
	return find(list)
}

func (c *cache) keep(key string, list statusList, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(list.raw) > maxCachedListSize || len(list.revoked) > maxCachedIdentifiers || !now.Before(list.until) {
		delete(c.lists, key) // the copy before this one is not the list any more
		return
	}
	if c.lists == nil {
		c.lists = make(map[string]statusList)
	}
	if _, ok := c.lists[key]; !ok && len(c.lists) >= maxCachedLists {
		oldest := ""
		for u, l := range c.lists {
			if oldest == "" || l.until.Before(c.lists[oldest].until) {
				oldest = u
			}
		}
		delete(c.lists, oldest)
	}
	c.lists[key] = list
}
