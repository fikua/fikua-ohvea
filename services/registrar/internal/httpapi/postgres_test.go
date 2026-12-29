package httpapi_test

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/fikua/fikua-ohvea/internal/pgtest"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/changes"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/regcert"
)

// An index is given once, also after a restart.
func TestTheIndexesInPostgres(t *testing.T) {
	at := pgtest.URL(t)
	if at == "" {
		t.Skip("no TEST_DATABASE_URL")
	}
	ctx := context.Background()
	var last map[string]int64
	for i, step := range []struct {
		ids  []string
		same string // keeps its index
	}{{[]string{"a", "b"}, ""}, {[]string{"b"}, "b"}, {nil, ""}, {[]string{"a", "b", "c"}, ""}, {[]string{"c", "a"}, "a"}} {
		pg, err := changes.OpenPostgres(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		got, err := pg.Sync(ctx, step.ids)
		pg.Close()
		if err != nil || len(got) != len(step.ids) {
			t.Fatalf("step %d: %v, %v", i, got, err)
		}
		if step.same != "" && got[step.same] != last[step.same] {
			t.Errorf("step %d: %s has another index", i, step.same)
		}
		if i == 0 && (got["a"] > 1 || got["b"] > 1) || i == 3 && (got["a"] < 2 || got["b"] < 2 || got["c"] < 2) {
			t.Errorf("step %d: %v", i, got)
		}
		last = got
	}
}

func openPostgres(t *testing.T) (*changes.Postgres, string) {
	t.Helper()
	at := pgtest.URL(t)
	if at == "" {
		t.Skip("no TEST_DATABASE_URL")
	}
	pg, err := changes.OpenPostgres(context.Background(), at)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Close)
	return pg, at
}

// Two writers never see a half-written list: each answer has one index for each
// certificate, and no index is of two of them.
func TestTheIndexesAtTheSameTime(t *testing.T) {
	pg, _ := openPostgres(t)
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			ids := []string{"a", "b", strconv.Itoa(i % 4)}
			got, err := pg.Sync(context.Background(), ids)
			if err != nil || len(got) != len(ids) {
				t.Errorf("%v, %v", got, err)
			}
		})
	}
	wg.Wait()
}

func TestTheListIsFullInPostgres(t *testing.T) {
	pg, at := openPostgres(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, at)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, "ALTER TABLE certificate_indexes ALTER COLUMN idx RESTART WITH "+strconv.Itoa(regcert.ListSize-1)); err != nil {
		t.Fatal(err)
	}
	if got, err := pg.Sync(ctx, []string{"last"}); err != nil || got["last"] != regcert.ListSize-1 {
		t.Errorf("the last index: %v, %v", got, err)
	}
	if _, err := pg.Sync(ctx, []string{"last", "one more"}); !errors.Is(err, regcert.ErrFull) {
		t.Errorf("got %v", err)
	}
}

// The activation keeps, in the database, which suspension of the file it ends.
func TestTheActivationInPostgres(t *testing.T) {
	pg, _ := openPostgres(t)
	store := stored{pg, pg}
	const at = "2027-01-01T00:00:00Z"
	s := withFile(t, store, suspended(t, at))
	must(t, s, portalStatus, `{"status":"active","reason":"r"}`)
	if got := portal(t, withFile(t, store, suspended(t, at))); got != http.StatusOK {
		t.Errorf("the restart lost the activation: %d", got)
	}
}
