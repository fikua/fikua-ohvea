package changes

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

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
	pg.wait = 10 * time.Second
	if _, err := pg.Sync(t.Context(), []string{"a"}); err != nil {
		t.Error(err)
	}
}

// proxy goes to the database of raw. It loses the answers of the next lose
// messages with the text "lose-me": the database does what they say.
func proxy(t *testing.T, raw string, lose *atomic.Int32) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	database := u.Host
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", database)
			if err != nil {
				_ = client.Close()
				return
			}
			var lost atomic.Bool
			go func() {
				defer func() { _ = client.Close() }()
				buf := make([]byte, 64<<10)
				for {
					n, err := server.Read(buf)
					if err != nil || lost.Load() {
						return
					}
					if _, err := client.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
			go func() {
				defer func() { _ = server.Close() }()
				buf := make([]byte, 64<<10)
				for {
					n, err := client.Read(buf)
					if err != nil {
						return
					}
					if bytes.Contains(buf[:n], []byte("lose-me")) && lose.Add(-1) >= 0 {
						lost.Store(true)
					}
					if _, err := server.Write(buf[:n]); err != nil {
						return
					}
					if lost.Load() {
						_, _ = io.Copy(io.Discard, client) // until the client sees that nobody answers
						return
					}
				}
			}()
		}
	}()
	u.Host = listener.Addr().String()
	return u.String()
}

func TestAnAnswerThatIsLost(t *testing.T) {
	conn, url := connect(t)
	var lose atomic.Int32
	pg, err := OpenPostgres(t.Context(), proxy(t, url, &lose))
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	entries := func(want int) {
		t.Helper()
		all, err := pg.All(t.Context())
		if err != nil || len(all) != want {
			t.Fatalf("%d entries, %v", len(all), err)
		}
	}
	entry := Entry{At: time.Now(), Kind: Status, Actor: "op", Reason: "lose-me", Identifier: "x"}
	lose.Store(1)
	first, err := pg.Append(t.Context(), entry)
	if err != nil || first.ID == 0 {
		t.Fatalf("one lost answer: %+v, %v", first, err)
	}
	entries(1)
	lose.Store(2)
	second, err := pg.Append(t.Context(), entry)
	if !errors.Is(err, ErrUnknown) || !errors.Is(err, ErrStore) || second.ID <= first.ID {
		t.Fatalf("two lost answers: %+v, %v", second, err)
	}
	for range 2 {
		if again, err := pg.Append(t.Context(), second); err != nil || again.ID != second.ID {
			t.Errorf("%+v, %v", again, err)
		}
	}
	entries(2)

	// Another row has the ID: the entry is not in the log.
	if _, err := conn.Exec(t.Context(), `SELECT setval(pg_get_serial_sequence('changes', 'id'), 1, false)`); err != nil {
		t.Fatal(err)
	}
	other := entry
	other.Reason = "another"
	if _, err := pg.Append(t.Context(), other); !errors.Is(err, ErrStore) || errors.Is(err, ErrUnknown) {
		t.Errorf("a new entry with a taken ID: %v", err)
	}
	other.ID = second.ID
	if _, err := pg.Append(t.Context(), other); !errors.Is(err, ErrStore) || errors.Is(err, ErrUnknown) {
		t.Errorf("an entry whose ID has another row: %v", err)
	}
	if _, err := conn.Exec(t.Context(), `SELECT setval(pg_get_serial_sequence('changes', 'id'), 100)`); err != nil {
		t.Fatal(err)
	}

	// What PostgreSQL refuses is not there.
	entry.Reason = "a\x00b"
	if _, err := pg.Append(t.Context(), entry); !errors.Is(err, ErrStore) || errors.Is(err, ErrUnknown) {
		t.Errorf("a refusal: %v", err)
	}
	entry.ID = 99
	if _, err := pg.Append(t.Context(), entry); !errors.Is(err, ErrStore) || errors.Is(err, ErrUnknown) {
		t.Errorf("a refusal of an unsure entry: %v", err)
	}
	entry.ID = 0
	// Who asks went away.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	entry.Reason = "r"
	if _, err := pg.Append(ctx, entry); err != nil {
		t.Error(err)
	}
	entries(3)
}

func TestWhatIsRefused(t *testing.T) {
	for _, c := range []struct {
		severity, code string
		want           bool
	}{{"ERROR", "23505", true}, {"ERROR", "53100", true}, {"FATAL", "57P01", false}, {"ERROR", "57014", false}, {"ERROR", "08006", false}, {"FATAL", "53300", false}} {
		if got := refused(fmt.Errorf("x: %w", &pgconn.PgError{Severity: c.severity, Code: c.code})); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
	if refused(context.DeadlineExceeded) {
		t.Error("no answer is not a refusal")
	}
}
