package store_test

import (
	"context"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/store"
)

// contract runs the same checks on every Store.
func contract(t *testing.T, s store.Store, list string) {
	t.Helper()
	ctx := context.Background()
	if _, err := s.Latest(ctx, list); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("Latest of an empty list: %v", err)
	}
	if _, err := s.History(ctx, list); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("History of an empty list: %v", err)
	}
	at := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	v := func(seq int) store.Version {
		return store.Version{List: list, Sequence: seq, IssuedAt: at, NextUpdate: at.AddDate(0, 6, 0),
			ContentHash: "h" + strconv.Itoa(seq), StatusDates: map[string]time.Time{"change " + strconv.Itoa(seq): at}, JSON: []byte(`{"n":` + strconv.Itoa(seq) + `}`), JWS: []byte("jws" + strconv.Itoa(seq))}
	}
	if err := s.Add(ctx, v(2)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a first version with sequence 2: %v", err)
	}
	for seq := 1; seq <= 2; seq++ {
		if err := s.Add(ctx, v(seq)); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Add(ctx, v(2)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a repeated sequence number: %v", err)
	}
	if err := s.Add(ctx, v(4)); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a gap in the sequence: %v", err)
	}
	latest, err := s.Latest(ctx, list)
	if err != nil || latest.Sequence != 2 || string(latest.JWS) != "jws2" || string(latest.JSON) != `{"n":2}` ||
		!latest.IssuedAt.Equal(at) || !latest.NextUpdate.Equal(at.AddDate(0, 6, 0)) || latest.ContentHash != "h2" || !latest.StatusDates["change 2"].Equal(at) {
		t.Fatalf("Latest = %+v, %v", latest, err)
	}
	first, err := s.Get(ctx, list, 1)
	if err != nil || string(first.JWS) != "jws1" {
		t.Fatalf("Get 1 = %+v, %v", first, err)
	}
	for _, seq := range []int{0, 3} {
		if _, err := s.Get(ctx, list, seq); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("Get %d: %v", seq, err)
		}
	}
	hist, err := s.History(ctx, list)
	if err != nil || len(hist) != 2 || hist[0].Sequence != 1 || hist[1].Sequence != 2 || hist[0].JWS != nil {
		t.Fatalf("History = %+v, %v", hist, err)
	}
	if err := s.Ping(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestMemory(t *testing.T) { contract(t, store.NewMemory(), "pid-providers") }

// TestPostgres runs when TEST_DATABASE_URL (CI) or DATABASE_URL is set.
func TestPostgres(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		url = os.Getenv("DATABASE_URL")
	}
	if url == "" {
		t.Skip("no TEST_DATABASE_URL or DATABASE_URL")
	}
	ctx := context.Background()
	pg, err := store.OpenPostgres(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	// Applying the schema again must work: it runs at every start.
	pg2, err := store.OpenPostgres(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	pg2.Close()
	contract(t, pg, "test-"+strconv.FormatInt(time.Now().UnixNano(), 10))
}

func TestPostgresRefusesABadURL(t *testing.T) {
	if _, err := store.OpenPostgres(context.Background(), "postgres://127.0.0.1:1/none?connect_timeout=1"); err == nil {
		t.Fatal("connected")
	}
	if _, err := store.OpenPostgres(context.Background(), "::"); err == nil {
		t.Fatal("accepted a bad URL")
	}
}
