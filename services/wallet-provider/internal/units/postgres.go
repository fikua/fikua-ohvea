package units

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/exaring/otelpgx"
	"github.com/go-webauthn/webauthn/webauthn"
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
		return nil, fmt.Errorf("units: connecting: %w", err)
	}
	// The statement and its placeholders in the traces, never the values.
	cfg.ConnConfig.Tracer = otelpgx.NewTracer(otelpgx.WithDisableAcquireTracer())
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("units: connecting: %w", err)
	}
	if _, err := pool.Exec(ctx, schemaSQL); err != nil {
		pool.Close()
		return nil, fmt.Errorf("units: applying the schema: %w", err)
	}
	return &Postgres{pool: pool}, nil
}

// Close releases the connections.
func (p *Postgres) Close() { p.pool.Close() }

// Ping checks the connection, for the health check.
func (p *Postgres) Ping(ctx context.Context) error { return p.pool.Ping(ctx) }

const unitColumns = `id, handle, passkey, code_hash, created_at, last_seen, revoked_at, revoke_reason, network`

func scanUnit(row pgx.CollectableRow) (Unit, error) {
	var u Unit
	var passkey []byte
	var revoked *time.Time
	if err := row.Scan(&u.ID, &u.Handle, &passkey, &u.CodeHash, &u.CreatedAt, &u.LastSeen, &revoked, &u.RevokeReason, &u.Network); err != nil {
		return Unit{}, err
	}
	if revoked != nil {
		u.RevokedAt = *revoked
	}
	return u, json.Unmarshal(passkey, &u.Passkey)
}

func (p *Postgres) one(ctx context.Context, where string, value any) (Unit, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+unitColumns+` FROM units WHERE `+where, value)
	if err != nil {
		return Unit{}, err
	}
	u, err := pgx.CollectExactlyOneRow(rows, scanUnit)
	if errors.Is(err, pgx.ErrNoRows) {
		return Unit{}, ErrNotFound
	}
	return u, err
}

// CreateUnit implements Store.
func (p *Postgres) CreateUnit(ctx context.Context, u Unit) error {
	passkey, err := json.Marshal(u.Passkey)
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, `INSERT INTO units (id, handle, passkey, code_hash, created_at, last_seen, network) VALUES ($1,$2,$3,$4,$5,$6,coalesce($7::bytea, ''))`,
		u.ID, u.Handle, passkey, u.CodeHash, u.CreatedAt, u.LastSeen, u.Network)
	return err
}

// Unit implements Store.
func (p *Postgres) Unit(ctx context.Context, id string) (Unit, error) {
	return p.one(ctx, `id = $1`, id)
}

// UnitByHandle implements Store.
func (p *Postgres) UnitByHandle(ctx context.Context, handle []byte) (Unit, error) {
	return p.one(ctx, `handle = $1`, handle)
}

// UnitByCode implements Store.
func (p *Postgres) UnitByCode(ctx context.Context, codeHash []byte) (Unit, error) {
	return p.one(ctx, `code_hash = $1`, codeHash)
}

// Units implements Store.
func (p *Postgres) Units(ctx context.Context) ([]Unit, error) {
	rows, err := p.pool.Query(ctx, `SELECT `+unitColumns+` FROM units ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanUnit)
}

// Seen implements Store.
func (p *Postgres) Seen(ctx context.Context, id string, passkey webauthn.Credential, at time.Time) error {
	raw, err := json.Marshal(passkey)
	if err != nil {
		return err
	}
	_, err = p.pool.Exec(ctx, `UPDATE units SET passkey = $2, last_seen = $3 WHERE id = $1`, id, raw, at)
	return err
}

// Revoke implements Store. The update locks the unit, so an attestation that is
// being added at the same time waits and sees it revoked.
func (p *Postgres) Revoke(ctx context.Context, id, reason string, at time.Time) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE units SET network = '', revoked_at = coalesce(revoked_at, $2),
			revoke_reason = CASE WHEN revoked_at IS NULL THEN $3 ELSE revoke_reason END WHERE id = $1`, id, at, reason)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		if _, err := tx.Exec(ctx, `UPDATE attestations SET revoked = true WHERE unit_id = $1`, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM unit_keys WHERE unit_id = $1`, id)
		return err
	})
}

// addKeysLock makes the additions of keys one after the other: the limit of all
// the units needs a count that nobody changes.
const addKeysLock = 0x6f68766561 // "ohvea"

// AddKeys implements Store. The lock of the unit makes a revocation wait, and
// then it finds these keys too.
func (p *Postgres) AddKeys(ctx context.Context, unitID string, keys []Key, limits Limits) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, int64(addKeysLock)); err != nil {
			return err
		}
		var revoked bool
		err := tx.QueryRow(ctx, `SELECT revoked_at IS NOT NULL FROM units WHERE id = $1 FOR UPDATE`, unitID).Scan(&revoked)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if revoked {
			return ErrRevoked
		}
		counts, err := count(ctx, tx, unitID, limits.Since)
		if err != nil {
			return err
		}
		if limits.Pass(counts, len(keys)) {
			return ErrFull
		}
		_, err = tx.CopyFrom(ctx, pgx.Identifier{"unit_keys"}, []string{"id", "unit_id", "sealed"},
			pgx.CopyFromSlice(len(keys), func(i int) ([]any, error) { return []any{keys[i].ID, unitID, keys[i].Sealed}, nil }))
		return err
	})
}

func count(ctx context.Context, db interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}, unitID string, since time.Time) (Counts, error) {
	var c Counts
	err := db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE k.unit_id = $1), count(*), count(*) FILTER (WHERE u.created_at > $2),
		count(*) FILTER (WHERE u.network <> '' AND u.network = (SELECT network FROM units WHERE id = $1))
		FROM unit_keys k JOIN units u ON u.id = k.unit_id`, unitID, since).Scan(&c.Unit, &c.All, &c.New, &c.Network)
	return c, err
}

// Keys implements Store.
func (p *Postgres) Keys(ctx context.Context, unitID string, ids []string) ([]Key, error) {
	rows, err := p.pool.Query(ctx, `SELECT id, unit_id, sealed FROM unit_keys WHERE unit_id = $1 AND id = ANY($2)`, unitID, ids)
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Key])
	if err != nil {
		return nil, err
	}
	byID := map[string]Key{}
	for _, k := range found {
		byID[k.ID] = k
	}
	out := make([]Key, 0, len(ids))
	for _, id := range ids {
		k, ok := byID[id]
		if !ok {
			return nil, ErrNotFound
		}
		out = append(out, k)
	}
	return out, nil
}

// CountKeys implements Store.
func (p *Postgres) CountKeys(ctx context.Context, unitID string, since time.Time) (Counts, error) {
	return count(ctx, p.pool, unitID, since)
}

// KeysByUnit implements Store.
func (p *Postgres) KeysByUnit(ctx context.Context) (map[string]int, error) {
	rows, err := p.pool.Query(ctx, `SELECT unit_id, count(*) FROM unit_keys GROUP BY unit_id`)
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	var id string
	var n int
	_, err = pgx.ForEachRow(rows, []any{&id, &n}, func() error { out[id] = n; return nil })
	return out, err
}

// DeleteKeys implements Store.
func (p *Postgres) DeleteKeys(ctx context.Context, unitID string, ids []string) ([]Key, error) {
	rows, err := p.pool.Query(ctx, `DELETE FROM unit_keys WHERE unit_id = $1 AND id = ANY($2) RETURNING id, unit_id, sealed`, unitID, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Key])
}

// UnusedKeys implements Store.
func (p *Postgres) UnusedKeys(ctx context.Context, before time.Time) ([]Key, error) {
	rows, err := p.pool.Query(ctx, `SELECT k.id, k.unit_id, k.sealed FROM unit_keys k JOIN units u ON u.id = k.unit_id WHERE u.last_seen < $1`, before)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Key])
}

// AddAttestation implements Store.
func (p *Postgres) AddAttestation(ctx context.Context, a Attestation) error {
	tag, err := p.pool.Exec(ctx, `INSERT INTO attestations (list, idx, unit_id, at, until, revoked)
		SELECT $1, $2, id, $4, $5, revoked_at IS NOT NULL FROM units WHERE id = $3 FOR UPDATE
		ON CONFLICT DO NOTHING`, a.List, a.Index, a.UnitID, a.At, a.Until)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrTaken
	}
	return nil
}

// Attestations implements Store.
func (p *Postgres) Attestations(ctx context.Context, unitID string) ([]Attestation, error) {
	rows, err := p.pool.Query(ctx, `SELECT list, idx, unit_id, at, until, revoked FROM attestations WHERE unit_id = $1 ORDER BY at`, unitID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Attestation])
}

// RevokedIn implements Store.
func (p *Postgres) RevokedIn(ctx context.Context, list string, now time.Time) ([]int64, error) {
	rows, err := p.pool.Query(ctx, `SELECT idx FROM attestations WHERE list = $1 AND revoked AND until > $2`, list, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}
