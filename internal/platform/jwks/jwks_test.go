package jwks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
)

type idp struct {
	set     jwk.Set
	fetches atomic.Int32
	down    atomic.Bool
	srv     *httptest.Server
}

func newIDP(t *testing.T) *idp {
	t.Helper()
	p := &idp{set: jwk.NewSet()}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.fetches.Add(1)
		if p.down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(p.set)
	}))
	t.Cleanup(p.srv.Close)
	p.add(t, "k1")
	return p
}

func (p *idp) add(t *testing.T, kid string) {
	t.Helper()
	raw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, err := jwk.Import(raw.Public())
	if err != nil {
		t.Fatal(err)
	}
	_ = key.Set(jwk.KeyIDKey, kid)
	_ = p.set.AddKey(key)
}

func TestKeyFetchedOnceAndCached(t *testing.T) {
	p := newIDP(t)
	s := New(p.srv.URL, nil)
	for range 3 {
		if _, err := s.Key(context.Background(), "k1"); err != nil {
			t.Fatal(err)
		}
	}
	if n := p.fetches.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1", n)
	}
}

func TestUnknownKeyRefetchedAfterTheGap(t *testing.T) {
	p := newIDP(t)
	s := New(p.srv.URL, nil)
	clock := time.Now()
	s.SetClock(func() time.Time { return clock })
	_, _ = s.Key(context.Background(), "k1")

	p.add(t, "k2")
	if _, err := s.Key(context.Background(), "k2"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("inside the gap: %v", err)
	}
	clock = clock.Add(refetchGap)
	if _, err := s.Key(context.Background(), "k2"); err != nil {
		t.Fatalf("after the gap: %v", err)
	}
	clock = clock.Add(refetchGap)
	if _, err := s.Key(context.Background(), "k9"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("never published: %v", err)
	}
}

func TestDownAndOldKeysKept(t *testing.T) {
	p := newIDP(t)
	p.down.Store(true)
	s := New(p.srv.URL, nil)
	clock := time.Now()
	s.SetClock(func() time.Time { return clock })
	if _, err := s.Key(context.Background(), "k1"); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("down from the start: %v", err)
	}

	p.down.Store(false)
	clock = clock.Add(refetchGap)
	if _, err := s.Key(context.Background(), "k1"); err != nil {
		t.Fatal(err)
	}
	p.down.Store(true)
	clock = clock.Add(keysTTL + time.Second)
	if _, err := s.Key(context.Background(), "k1"); err != nil {
		t.Fatalf("old keys not kept: %v", err)
	}
	if _, err := s.Key(context.Background(), "k2"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key while down, inside the gap: %v", err)
	}
	// After the gap the stale set is fetched again, fails, and is kept:
	// k2 is still unknown, and no second fetch happens in the same call.
	clock = clock.Add(refetchGap)
	before := p.fetches.Load()
	if _, err := s.Key(context.Background(), "k2"); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("unknown key while down: %v", err)
	}
	if n := p.fetches.Load() - before; n != 1 {
		t.Fatalf("fetches = %d, want 1", n)
	}
}

func TestBadResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("not json")) }))
	defer srv.Close()
	if _, err := New(srv.URL, nil).Key(context.Background(), "k1"); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("not json: %v", err)
	}
	if _, err := New("http://127.0.0.1:1/certs", nil).Key(context.Background(), "k1"); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("unreachable: %v", err)
	}
	if _, err := New("://bad", nil).Key(context.Background(), "k1"); !errors.Is(err, ErrNoKeys) {
		t.Fatalf("bad url: %v", err)
	}
}
