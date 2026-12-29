package store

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
)

//go:embed sql/schema.sql
var schemaSQL string

// Postgres is a Store in PostgreSQL, in the role's own schema (search_path).
type Postgres struct{ pool *pgxpool.Pool }

// OpenPostgres connects to url and applies the embedded schema.
func OpenPostgres(ctx context.Context, url string) (*Postgres, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("store: connecting: %w", err)
	}
	// Every query is a child span with its statement and placeholders,
	// never the parameter values (OBS-11).
	cfg.ConnConfig.Tracer = otelpgx.NewTracer(otelpgx.WithDisableAcquireTracer())
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("store: connecting: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: connecting: %w", err)
	}
	if _, err := pool.Exec(ctx, schemaSQL); err != nil {
		pool.Close()
		return nil, fmt.Errorf("store: applying the schema: %w", err)
	}
	return &Postgres{pool: pool}, nil
}

// Close releases the connections.
func (p *Postgres) Close() { p.pool.Close() }

const columns = `list_name, sequence_number, issued_at, next_update, content_hash, status_dates`

func scan(row pgx.Row, withBody bool) (Version, error) {
	var v Version
	dest := []any{&v.List, &v.Sequence, &v.IssuedAt, &v.NextUpdate, &v.ContentHash, &v.StatusDates}
	if withBody {
		dest = append(dest, &v.JSON, &v.JWS)
	}
	if err := row.Scan(dest...); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Version{}, ErrNotFound
		}
		return Version{}, err
	}
	v.IssuedAt, v.NextUpdate = v.IssuedAt.UTC(), v.NextUpdate.UTC()
	return v, nil
}

// Latest implements Store.
func (p *Postgres) Latest(ctx context.Context, list string) (Version, error) {
	return scan(p.pool.QueryRow(ctx, `SELECT `+columns+`, lote_json, lote_jws FROM versions
		WHERE list_name = $1 ORDER BY sequence_number DESC LIMIT 1`, list), true)
}

// Get implements Store.
func (p *Postgres) Get(ctx context.Context, list string, sequence int) (Version, error) {
	return scan(p.pool.QueryRow(ctx, `SELECT `+columns+`, lote_json, lote_jws FROM versions
		WHERE list_name = $1 AND sequence_number = $2`, list, sequence), true)
}

// History implements Store.
func (p *Postgres) History(ctx context.Context, list string) ([]Version, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+columns+` FROM versions
		WHERE list_name = $1 ORDER BY sequence_number`, list)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Version
	for rows.Next() {
		v, err := scan(rows, false)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	return out, nil
}

// Add implements Store. The primary key makes two writers with the same
// sequence number conflict; the insert refuses a gap in the sequence.
func (p *Postgres) Add(ctx context.Context, v Version) error {
	dates := v.StatusDates
	if dates == nil {
		dates = map[string]time.Time{} // never NULL
	}
	tag, err := p.pool.Exec(ctx, `INSERT INTO versions
		(list_name, sequence_number, issued_at, next_update, content_hash, lote_json, lote_jws, status_dates)
		SELECT $1::text, $2::integer, $3::timestamptz, $4::timestamptz, $5::text, $6::bytea, $7::bytea, $8::jsonb
		WHERE $2::integer = COALESCE((SELECT max(sequence_number) FROM versions WHERE list_name = $1::text), 0) + 1`,
		v.List, v.Sequence, v.IssuedAt, v.NextUpdate, v.ContentHash, v.JSON, v.JWS, dates)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return ErrConflict
		}
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrConflict
	}
	return nil
}

// Ping implements Store.
func (p *Postgres) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }
