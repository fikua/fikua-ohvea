package httpapi_test

import (
	"context"
	"testing"

	"github.com/fikua/fikua-ohvea/internal/pgtest"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/changes"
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
