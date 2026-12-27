package statuslistcheck

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countedList serves a list that the test can change, and counts the reads.
type countedList struct {
	uri    string
	client *http.Client
	reads  atomic.Int32
	mu     sync.Mutex
	bits   []byte
	opts   tokenOpts
	down   bool
}

func newCountedList(t *testing.T, bits []byte, opts tokenOpts) *countedList {
	l := &countedList{bits: bits, opts: opts}
	uri, client := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.reads.Add(1)
		l.mu.Lock()
		defer l.mu.Unlock()
		if l.down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		list(t, l.bits, l.opts)(w, r)
	}))
	l.uri, l.client = uri+"/", client
	return l
}

func (l *countedList) set(bits []byte, down bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.bits, l.down = bits, down
}

func TestAListIsReadOnceUntilItsTime(t *testing.T) {
	now := time.Now()
	for name, tc := range map[string]struct {
		claims map[string]any
		until  time.Duration
	}{
		"no ttl":              {nil, MaxAge},
		"a long ttl":          {map[string]any{"ttl": 43200}, MaxAge},
		"a short ttl":         {map[string]any{"ttl": 60}, time.Minute},
		"it expires sooner":   {map[string]any{"ttl": 200, "exp": now.Add(90 * time.Second).Unix()}, 89 * time.Second},
		"a ttl of zero":       {map[string]any{"ttl": 0}, 0},
		"a ttl below zero":    {map[string]any{"ttl": -5}, 0},
		"a ttl with no limit": {map[string]any{"ttl": 1e300}, MaxAge},
	} {
		t.Run(name, func(t *testing.T) {
			l := newCountedList(t, []byte{0}, tokenOpts{claims: tc.claims})
			var c cache
			read := func(at time.Duration) (uint8, error) {
				return c.status(context.Background(), l.client, l.uri, 1, anySigner, now.Add(at))
			}
			if status, err := read(0); err != nil || status != StatusValid {
				t.Fatalf("first: %d, %v", status, err)
			}
			l.set([]byte{0b01_00}, false) // entry 1 is revoked now
			if tc.until > 0 {
				if status, err := read(tc.until - time.Second); err != nil || status != StatusValid || l.reads.Load() != 1 {
					t.Errorf("before its time: %d, %v, %d reads", status, err, l.reads.Load())
				}
			}
			if tc.claims["exp"] != nil {
				return // the server has no newer list to give
			}
			if status, err := read(tc.until); err != nil || status != StatusInvalid || l.reads.Load() != 2 {
				t.Errorf("at its time: %d, %v, %d reads", status, err, l.reads.Load())
			}
		})
	}
}

// An old copy never replaces a list that cannot be read.
func TestAnOldListIsNotUsedWhenTheNewOneFails(t *testing.T) {
	l := newCountedList(t, []byte{0}, tokenOpts{})
	var c cache
	now := time.Now()
	if _, err := c.status(context.Background(), l.client, l.uri, 0, anySigner, now); err != nil {
		t.Fatal(err)
	}
	l.set(nil, true)
	if _, err := c.status(context.Background(), l.client, l.uri, 0, anySigner, now.Add(MaxAge)); err == nil {
		t.Error("an old list was used")
	}
}

// The list of one issuer says nothing about the credential of another.
func TestACachedListIsCheckedForEachIssuer(t *testing.T) {
	l := newCountedList(t, []byte{0}, tokenOpts{})
	var c cache
	if _, err := c.status(context.Background(), l.client, l.uri, 0, anySigner, time.Now()); err != nil {
		t.Fatal(err)
	}
	refused := errors.New("not the signer of this issuer")
	if _, err := c.status(context.Background(), l.client, l.uri, 0, func([]*x509.Certificate) error { return refused }, time.Now()); !errors.Is(err, refused) {
		t.Errorf("got %v", err)
	}
}

func TestAnEntryNewerThanTheCopyIsRead(t *testing.T) {
	l := newCountedList(t, []byte{0}, tokenOpts{})
	var c cache
	if _, err := c.status(context.Background(), l.client, l.uri, 0, anySigner, time.Now()); err != nil {
		t.Fatal(err)
	}
	l.set([]byte{0, 0b01}, false)
	if status, err := c.status(context.Background(), l.client, l.uri, 4, anySigner, time.Now()); err != nil || status != StatusInvalid {
		t.Errorf("got %d, %v", status, err)
	}
}

func TestAListIsNotUsedAfterItsExpiry(t *testing.T) {
	now := time.Now()
	exp := float64(now.Add(90 * time.Second).Unix())
	if until := (tokenClaims{Expiration: &exp}).usableUntil(now); until.Unix() != int64(exp) {
		t.Errorf("until %v, want the expiry", until)
	}
}

// The conformance suite looks for the read in each test.
func TestCheckValidNowReadsEachTime(t *testing.T) {
	l := newCountedList(t, []byte{0b01_00}, tokenOpts{})
	saved := httpClient
	httpClient = l.client
	t.Cleanup(func() { httpClient = saved })
	for want := int32(1); want <= 2; want++ {
		if err := CheckValidNow(context.Background(), StatusListRef{URI: l.uri}, anySigner); err != nil || l.reads.Load() != want {
			t.Errorf("%v, %d reads, want %d", err, l.reads.Load(), want)
		}
	}
}

// The address and the entry are unique to a credential, or to the network.
func TestTheErrorDoesNotTellTheEntry(t *testing.T) {
	l := newCountedList(t, []byte{0}, tokenOpts{})
	saved := httpClient
	httpClient = l.client
	t.Cleanup(func() { httpClient = saved })
	check := func() {
		t.Helper()
		err := CheckValidNow(context.Background(), StatusListRef{Idx: 48151, URI: l.uri}, anySigner)
		if err == nil || strings.Contains(err.Error(), "48151") || strings.Contains(err.Error(), l.uri) {
			t.Errorf("got %v", err)
		}
	}
	check() // out of the list
	l.set(nil, true)
	check() // not available
}

func TestTheCacheHasALimit(t *testing.T) {
	var c cache
	now := time.Now()
	for i := range maxCachedLists + 5 {
		c.keep(strconv.Itoa(i), statusList{until: now.Add(time.Duration(i+1) * time.Second)}, now)
	}
	if _, ok := c.lists["0"]; ok || len(c.lists) != maxCachedLists {
		t.Errorf("%d lists, the oldest is there: %t", len(c.lists), ok)
	}
	c.keep("large", statusList{raw: make([]byte, maxCachedListSize+1), until: now.Add(time.Hour)}, now)
	if _, ok := c.lists["large"]; ok {
		t.Error("a list over the limit was kept")
	}
	c.keep("20", statusList{raw: make([]byte, maxCachedListSize+1), until: now.Add(time.Hour)}, now)
	if _, ok := c.lists["20"]; ok {
		t.Error("the copy before a list over the limit was kept")
	}
}
