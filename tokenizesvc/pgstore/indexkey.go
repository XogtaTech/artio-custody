package pgstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/pg"
)

// ErrIndexKey means the HMAC service holds a k_index the index was not built
// with. Every card would look new, and be given a second token.
var ErrIndexKey = errors.New("pgstore: this is not the k_index the index was built with")

// IndexKeyCheck is what CheckIndexKey did.
type IndexKeyCheck string

const (
	// IndexKeyMatches: the key is the one recorded for this index.
	IndexKeyMatches IndexKeyCheck = "matches"
	// IndexKeyRecorded: nothing was recorded, and now this key is.
	IndexKeyRecorded IndexKeyCheck = "recorded"
	// IndexKeyUnknown: nothing is recorded and nothing could be: on a standby,
	// by a role that may only read the check, or in a database from before it.
	IndexKeyUnknown IndexKeyCheck = "unknown"
)

// CheckIndexKey compares value, index.CheckPAN under the k_index in use, with
// the one recorded for an index table, and records it when there is none.
func (s *Store) CheckIndexKey(ctx context.Context, table string, value index.Key) (IndexKeyCheck, error) {
	if err := pg.CheckIdentifier("index table", table); err != nil {
		return "", err
	}
	var recorded []byte
	err := s.pool.QueryRow(ctx, `SELECT check_hmac FROM index_key_check WHERE generation = $1::regclass::oid`, table).Scan(&recorded)
	var pgErr *pgconn.PgError
	switch {
	case err == nil && bytes.Equal(recorded, value[:]):
		return IndexKeyMatches, nil
	case err == nil:
		return "", fmt.Errorf("%w: %s", ErrIndexKey, table)
	case errors.As(err, &pgErr) && pgErr.Code == "42P01": // undefined_table
		return IndexKeyUnknown, nil
	case !errors.Is(err, pgx.ErrNoRows):
		return "", fmt.Errorf("pgstore: reading the k_index check: %w", err)
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO index_key_check (generation, check_hmac) VALUES ($1::regclass::oid, $2) ON CONFLICT DO NOTHING`, table, value[:])
	// read_only_sql_transaction, a standby, or insufficient_privilege
	if errors.As(err, &pgErr) && (pgErr.Code == "25006" || pgErr.Code == "42501") {
		return IndexKeyUnknown, nil
	}
	if err != nil {
		return "", fmt.Errorf("pgstore: recording the k_index check: %w", err)
	}
	return IndexKeyRecorded, nil
}
