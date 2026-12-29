package changes

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fikua/fikua-ohvea/internal/pgtest"
)

func connect(t *testing.T) (*pgx.Conn, string) {
	t.Helper()
	url := pgtest.URL(t)
	if url == "" {
		t.Skip("no TEST_DATABASE_URL")
	}
	conn, err := pgx.Connect(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn, url
}

func TestATableOfAnEarlierVersion(t *testing.T) {
	conn, url := connect(t)
	if _, err := conn.Exec(t.Context(), `CREATE TABLE changes (id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, at TIMESTAMPTZ NOT NULL,
		kind TEXT NOT NULL, application TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', identifier TEXT NOT NULL,
		entity JSONB, service TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT '');
		INSERT INTO changes (at, kind, actor, identifier) VALUES (now(), 'status', 'op', 'x')`); err != nil {
		t.Fatal(err)
	}
	pg, err := OpenPostgres(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := pg.Append(t.Context(), Entry{At: at, Kind: Status, Actor: "op", Identifier: "y", Lifts: &at}); err != nil {
		t.Fatal(err)
	}
	all, err := pg.All(t.Context())
	if err != nil || len(all) != 2 || all[0].Lifts != nil || all[1].Lifts == nil || !all[1].Lifts.Equal(at) {
		t.Errorf("%+v, %v", all, err)
	}
}

// A database that does not answer does not stop the next operation for ever.
func TestAnOperationHasAnEnd(t *testing.T) {
	conn, url := connect(t)
	pg, err := OpenPostgres(t.Context(), url)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	pg.wait = 100 * time.Millisecond
	tx, err := conn.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), `LOCK TABLE certificate_indexes, changes IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	for name, do := range map[string]func(context.Context) error{
		"sync":   func(ctx context.Context) error { _, err := pg.Sync(ctx, []string{"a"}); return err },
		"append": func(ctx context.Context) error { _, err := pg.Append(ctx, Entry{}); return err },
		"all":    func(ctx context.Context) error { _, err := pg.All(ctx); return err },
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		if err := do(ctx); err == nil || ctx.Err() != nil {
			t.Errorf("%s: %v", name, err)
		}
		cancel()
	}
	if err := tx.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Sync(t.Context(), []string{"a"}); err != nil {
		t.Error(err)
	}
}
