// Package store is submission-service's PostgreSQL side. As submit_svc it may
// only read rounds.rounds and submissions.round_keys and insert into
// submissions.staging; tally-worker owns the submissions schema. anon-fb's
// integration tests run it against a real database.
package store

import (
	"context"
	"errors"
	"uuid"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/radix54/anon-fb-service/db"
	"github.com/radix54/anon-fb-submission/internal/api"
)

// Store implements api.Store on a connection pool.
type Store struct {
	pool *pgxpool.Pool
}

var _ api.Store = (*Store)(nil)

// New returns a Store that uses pool.
func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// OpenRound implements api.Store. The round must be open by state and by the
// database clock: opens_at <= now < closes_at (server step 1).
func (s *Store) OpenRound(ctx context.Context, rid uuid.UUID) (api.OpenRound, error) {
	var r api.OpenRound
	err := s.pool.QueryRow(ctx,
		`SELECT ring, pk_e_hash FROM rounds.rounds
		 WHERE rid = $1 AND state = 'open' AND opens_at <= now() AND now() < closes_at`, rid).
		Scan(&r.Ring, &r.EvaluatorKeyHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return api.OpenRound{}, api.ErrNotOpen
	}
	if err != nil {
		return api.OpenRound{}, err
	}
	return r, nil
}

// RoundKey implements api.Store.
func (s *Store) RoundKey(ctx context.Context, rid uuid.UUID) (api.RoundKey, error) {
	var k api.RoundKey
	err := s.pool.QueryRow(ctx,
		"SELECT nonce, k_eph_wrapped FROM submissions.round_keys WHERE rid = $1", rid).
		Scan(&k.Nonce, &k.Wrapped)
	if errors.Is(err, pgx.ErrNoRows) {
		return api.RoundKey{}, api.ErrNotOpen
	}
	if err != nil {
		return api.RoundKey{}, err
	}
	return k, nil
}

// Stage implements api.Store. The unique stage_digest turns a repeat into
// api.ErrDuplicate (SR8). The foreign key on round_keys turns a record for a
// round that tally-worker closed meanwhile into api.ErrNotOpen: its check
// holds a lock on the key row until the insert commits, so a close waits for
// inserts in flight and every later insert fails.
func (s *Store) Stage(ctx context.Context, rec api.Record) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO submissions.staging (rid, rec_id, stage_digest, nonce, blob)
		 VALUES ($1, $2, $3, $4, $5)`,
		rec.RoundID, rec.RecordID, rec.Digest, rec.Nonce, rec.Blob)
	switch db.SQLState(err) {
	case db.UniqueViolation:
		return api.ErrDuplicate
	case db.ForeignKeyViolation:
		return api.ErrNotOpen
	}
	return err
}
