package httpapi_test

import (
	"context"
	"crypto/rand"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/fikua/fikua-ohvea/services/registrar/internal/changes"
)

// schemaOf makes a schema for this test and returns the URL that uses it.
func schemaOf(t *testing.T, database string) string {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), database)
	if err != nil {
		t.Fatal(err)
	}
	name := "registrar_" + strings.ToLower(rand.Text())
	if _, err := conn.Exec(context.Background(), "CREATE SCHEMA "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = conn.Exec(context.Background(), "DROP SCHEMA "+name+" CASCADE")
		_ = conn.Close(context.Background())
	})
	u, err := url.Parse(database)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	q.Set("search_path", name)
	u.RawQuery = q.Encode()
	return u.String()
}

// An index is given once, also after a restart.
func TestTheIndexesInPostgres(t *testing.T) {
	database := os.Getenv("TEST_DATABASE_URL")
	if database == "" {
		t.Skip("no TEST_DATABASE_URL")
	}
	ctx := context.Background()
	at := schemaOf(t, database)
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
