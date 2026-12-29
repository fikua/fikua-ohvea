package changes

import (
	"context"
	_ "embed"
	"errors"
	"fmt"
	"time"

	"github.com/exaring/otelpgx"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/fikua/fikua-ohvea/services/registrar/internal/regcert"
)

//go:embed schema.sql
var schemaSQL string

// Postgres is a Store and a regcert.Ledger in PostgreSQL, in the role's own schema (search_path).
type Postgres struct {
	pool *pgxpool.Pool
	// wait is the longest that an operation takes. The changes go one after the
	// other, so one that waits for ever stops the suspensions too.
	wait time.Duration
}

// OpenPostgres connects to url and applies the schema.
func OpenPostgres(ctx context.Context, url string) (*Postgres, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("changes: connecting: %w", err)
	}
	// The statement and its placeholders in the traces, never the values.
	cfg.ConnConfig.Tracer = otelpgx.NewTracer(otelpgx.WithDisableAcquireTracer())
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("changes: connecting: %w", err)
	}
	if _, err := pool.Exec(ctx, schemaSQL); err != nil {
		pool.Close()
		return nil, fmt.Errorf("changes: applying the schema: %w", err)
	}
	return &Postgres{pool: pool, wait: 10 * time.Second}, nil
}

// Close releases the connections.
func (p *Postgres) Close() { p.pool.Close() }

// Append implements Store. The entry gets its ID first. When the answer of the
// insert is lost, the same insert again says whether the row is there.
func (p *Postgres) Append(ctx context.Context, e Entry) (Entry, error) {
	// Who asks can go away, and the entry is still written.
	ctx = context.WithoutCancel(ctx)
	if e.ID == 0 {
		if err := p.nextID(ctx, &e.ID); err != nil {
			return Entry{}, fmt.Errorf("%w: %w", ErrStore, err)
		}
		err := p.insert(ctx, e)
		if err == nil {
			return e, nil
		}
		if refused(err) { // also when another row has the ID: that is not e
			return Entry{}, fmt.Errorf("%w: %w", ErrStore, err)
		}
	}
	err := p.insert(ctx, e)
	if err == nil {
		return e, nil
	}
	if class(err) == "23" { // the ID is taken: by e, or by another row
		there, readErr := p.has(ctx, e)
		if there {
			return e, nil
		}
		if readErr == nil {
			return Entry{}, fmt.Errorf("%w: %w", ErrStore, err)
		}
		err = readErr
	}
	if class(err) == "22" { // PostgreSQL never takes this data, so it did not before
		return Entry{}, fmt.Errorf("%w: %w", ErrStore, err)
	}
	return e, fmt.Errorf("%w: %w: %w", ErrStore, ErrUnknown, err)
}

// class is the class of the SQLSTATE of err; empty when PostgreSQL did not answer.
func class(err error) string {
	if pg := new(pgconn.PgError); errors.As(err, &pg) && len(pg.Code) == 5 {
		return pg.Code[:2]
	}
	return ""
}

// refused says whether PostgreSQL did not run the statement. The end of a
// connection or of the server can come after the commit.
func refused(err error) bool {
	pg := new(pgconn.PgError)
	return errors.As(err, &pg) && pg.Severity == "ERROR" && class(err) != "08" && class(err) != "57"
}

func (p *Postgres) nextID(ctx context.Context, id *int64) error {
	ctx, cancel := context.WithTimeout(ctx, p.wait)
	defer cancel()
	return p.pool.QueryRow(ctx, `SELECT nextval(pg_get_serial_sequence('changes', 'id'))`).Scan(id)
}

// insert writes e with its ID.
func (p *Postgres) insert(ctx context.Context, e Entry) error {
	ctx, cancel := context.WithTimeout(ctx, p.wait)
	defer cancel()
	_, err := p.pool.Exec(ctx, `INSERT INTO changes (id, at, kind, application, actor, reason, identifier, identifiers, entity, service, status, lifts)
		OVERRIDING SYSTEM VALUE VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		e.ID, e.At, e.Kind, e.Application, e.Actor, e.Reason, e.Identifier, append([]string{}, e.Identifiers...), e.Entity, e.Service, e.Status, e.Lifts)
	return err
}

// has says whether the row with the ID of e is e.
func (p *Postgres) has(ctx context.Context, e Entry) (there bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, p.wait)
	defer cancel()
	err = p.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM changes WHERE id = $1 AND at = $2 AND kind = $3 AND application = $4
		AND actor = $5 AND reason = $6 AND identifier = $7 AND service = $8 AND status = $9)`,
		e.ID, e.At, e.Kind, e.Application, e.Actor, e.Reason, e.Identifier, e.Service, e.Status).Scan(&there)
	return there, err
}

// Sync implements regcert.Ledger.
func (p *Postgres) Sync(ctx context.Context, ids []string) (map[string]int64, error) {
	ctx, cancel := context.WithTimeout(ctx, p.wait)
	defer cancel()
	ids = append([]string{}, ids...) // never nil: NULL in SQL compares with nothing
	indexes := make(map[string]int64, len(ids))
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `LOCK TABLE certificate_indexes IN EXCLUSIVE MODE`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE certificate_indexes SET ended_at = now() WHERE ended_at IS NULL AND NOT (certificate = ANY($1))`, ids); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO certificate_indexes (certificate) SELECT id FROM unnest($1::text[]) AS id
			WHERE NOT EXISTS (SELECT 1 FROM certificate_indexes WHERE certificate = id AND ended_at IS NULL)`, ids); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT certificate, idx FROM certificate_indexes WHERE ended_at IS NULL`)
		if err != nil {
			return err
		}
		var id string
		var idx int64
		_, err = pgx.ForEachRow(rows, []any{&id, &idx}, func() error {
			if idx >= regcert.ListSize {
				return regcert.ErrFull
			}
			indexes[id] = idx
			return nil
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStore, err)
	}
	return indexes, nil
}

// All implements Store.
func (p *Postgres) All(ctx context.Context) ([]Entry, error) {
	ctx, cancel := context.WithTimeout(ctx, p.wait)
	defer cancel()
	rows, err := p.pool.Query(ctx, `SELECT id, at, kind, application, actor, reason, identifier, identifiers, entity, service, status, lifts FROM changes ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStore, err)
	}
	entries, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Entry, error) {
		var e Entry
		err := row.Scan(&e.ID, &e.At, &e.Kind, &e.Application, &e.Actor, &e.Reason, &e.Identifier, &e.Identifiers, &e.Entity, &e.Service, &e.Status, &e.Lifts)
		e.At = e.At.UTC()
		return e, err
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStore, err)
	}
	return entries, nil
}
