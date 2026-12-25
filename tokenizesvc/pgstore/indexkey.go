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

// ErrIndexKeyUnproved means the index has cards, and nothing says which k_index it was
// built with. The key in use is as likely to be the wrong one as the right one: recorded
// now, it would be certified for good.
var ErrIndexKeyUnproved = errors.New("pgstore: the index holds cards, and nothing says which k_index it was built with")

// IndexKeyCheck is what CheckIndexKey did.
type IndexKeyCheck string

const (
	// IndexKeyMatches: the key is the one recorded for this index.
	IndexKeyMatches IndexKeyCheck = "matches"
	// IndexKeyRecorded: the index is empty, and this is its key now.
	IndexKeyRecorded IndexKeyCheck = "recorded"
	// IndexKeyUnknown: the index is empty, on a standby, which can record nothing and
	// take no card either.
	IndexKeyUnknown IndexKeyCheck = "unknown"
)

// CheckIndexKey compares value, index.CheckPAN under the k_index in use, with
// the one recorded for an index table. For an empty table it records it. For one with
// cards and no record (a database from before the check, or one that was dumped and
// restored, whose tables have other oids) the error is ErrIndexKeyUnproved, until
// "rotate prove" has compared the key with cards.
func (s *Store) CheckIndexKey(ctx context.Context, table string, value index.Key) (IndexKeyCheck, error) {
	if err := pg.CheckIdentifier("index table", table); err != nil {
		return "", err
	}
	recorded, found, err := s.recordedCheck(ctx, table)
	if err != nil {
		return "", err
	}
	if found {
		if !bytes.Equal(recorded, value[:]) {
			return "", fmt.Errorf("%w: %s", ErrIndexKey, table)
		}
		return IndexKeyMatches, nil
	}
	var cards bool
	if err := s.pool.QueryRow(ctx, fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s)`, table)).Scan(&cards); err != nil {
		return "", fmt.Errorf("pgstore: whether %s has cards: %w", table, err)
	}
	if cards {
		return "", fmt.Errorf("%w: %s. Run `rotate prove`, which compares the key of the running hmacsvc with cards and records it "+
			"(after `tok-schemagen -key-custody`, for a database from before it)", ErrIndexKeyUnproved, table)
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO index_key_check (generation, check_hmac) SELECT $1::regclass::oid, $2
		WHERE NOT EXISTS (SELECT 1 FROM key_version k WHERE k.kind = 'k_index' AND k.check_value = $2 AND k.retired) ON CONFLICT DO NOTHING`, table, value[:])
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "25006" { // read_only_sql_transaction, a standby
		return IndexKeyUnknown, nil
	}
	if err != nil {
		return "", fmt.Errorf("pgstore: recording the k_index of the empty %s (apply `tok-schemagen -key-custody`, and let the first start write index_key_check): %w", table, err)
	}
	// Another service may have been first, with another key.
	if recorded, found, err = s.recordedCheck(ctx, table); err != nil {
		return "", err
	}
	if !found || !bytes.Equal(recorded, value[:]) {
		return "", fmt.Errorf("%w: %s", ErrIndexKey, table)
	}
	return IndexKeyRecorded, nil
}

func (s *Store) recordedCheck(ctx context.Context, table string) (value []byte, found bool, err error) {
	err = s.pool.QueryRow(ctx, `SELECT check_hmac FROM index_key_check WHERE generation = $1::regclass::oid`, table).Scan(&value)
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, pgx.ErrNoRows), errors.As(err, &pgErr) && pgErr.Code == "42P01": // undefined_table
		return nil, false, nil
	case err != nil:
		return nil, false, fmt.Errorf("pgstore: reading the k_index check: %w", err)
	}
	return value, true, nil
}
