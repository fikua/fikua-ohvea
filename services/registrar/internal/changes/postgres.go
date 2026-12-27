package changes

import (
	"context"
	_ "embed"
	"fmt"

	"github.com/exaring/otelpgx"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schemaSQL string

// Postgres is a Store in PostgreSQL, in the role's own schema (search_path).
type Postgres struct{ pool *pgxpool.Pool }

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
	return &Postgres{pool: pool}, nil
}

// Close releases the connections.
func (p *Postgres) Close() { p.pool.Close() }

// Append implements Store.
func (p *Postgres) Append(ctx context.Context, e Entry) (Entry, error) {
	err := p.pool.QueryRow(ctx, `INSERT INTO changes (at, kind, application, actor, reason, identifier, entity)
		VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
		e.At, e.Kind, e.Application, e.Actor, e.Reason, e.Identifier, e.Entity).Scan(&e.ID)
	if err != nil {
		return Entry{}, fmt.Errorf("%w: %w", ErrStore, err)
	}
	return e, nil
}

// All implements Store.
func (p *Postgres) All(ctx context.Context) ([]Entry, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, at, kind, application, actor, reason, identifier, entity FROM changes ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStore, err)
	}
	entries, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (Entry, error) {
		var e Entry
		err := row.Scan(&e.ID, &e.At, &e.Kind, &e.Application, &e.Actor, &e.Reason, &e.Identifier, &e.Entity)
		e.At = e.At.UTC()
		return e, err
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrStore, err)
	}
	return entries, nil
}
