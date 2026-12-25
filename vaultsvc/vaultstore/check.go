package vaultstore

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/pg"
)

// VaultID reads which vault this database is; a standby shares its primary's.
func VaultID(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	var id string
	err := pool.QueryRow(ctx, `SELECT vault_id::text FROM custody_vault`).Scan(&id)
	if err != nil {
		return "", fmt.Errorf("vaultstore: reading which vault this is (a database from before key custody needs `tok-schemagen -key-custody`): %w", err)
	}
	return id, nil
}

// sampleTimeout bounds SampleVersion: the table has no index by DEK version, so
// a version with few rows or none is looked for in all of it. A variable for
// the tests.
var sampleTimeout = 2 * time.Second

// VersionAbove is a DEK version above version that a row records, or zero. ok is
// false when it could not tell in the time it has: that no row does takes
// reading them all.
func (s *Store) VersionAbove(ctx context.Context, version int) (above int, ok bool, err error) {
	v, err := dekVersion32(version)
	if err != nil {
		return 0, false, err
	}
	ok, err = s.bounded(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, fmt.Sprintf(`SELECT dek_version FROM %s WHERE dek_version > $1 LIMIT 1`, s.table), v).Scan(&above)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return 0, false, fmt.Errorf("vaultstore: looking for rows above DEK v%d: %w", version, err)
	}
	return above, ok, nil
}

// bounded runs f in a transaction whose statements the server ends after
// sampleTimeout, waiting for a lock included. ok is false when it did.
func (s *Store) bounded(ctx context.Context, f func(pgx.Tx) error) (ok bool, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('statement_timeout', $1, true)`,
			strconv.FormatInt(sampleTimeout.Milliseconds(), 10)); err != nil {
			return err
		}
		return f(tx)
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "57014" { // query_canceled: the timeout
		return false, nil
	}
	return err == nil, err
}

// UnderAny is one of the versions that a row is recorded under, or zero. ok is false when it
// could not tell in the time it has.
func (s *Store) UnderAny(ctx context.Context, versions []int) (version int, ok bool, err error) {
	ok, err = s.bounded(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, fmt.Sprintf(`SELECT dek_version FROM %s WHERE dek_version = ANY($1) LIMIT 1`, s.table), versions).Scan(&version)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return 0, false, fmt.Errorf("vaultstore: looking for rows under DEKs that are not here: %w", err)
	}
	return version, ok, nil
}

// SampleVersion reads up to five rows recorded under a DEK version. ok is false
// when it could not in the time it has.
func (s *Store) SampleVersion(ctx context.Context, version int) (rows []Row, ok bool, err error) {
	v, err := dekVersion32(version)
	if err != nil {
		return nil, false, err
	}
	ok, err = s.bounded(ctx, func(tx pgx.Tx) error {
		got, err := tx.Query(ctx, fmt.Sprintf(`SELECT token, pan_ct FROM %s WHERE dek_version = $1 LIMIT 5`, s.table), v)
		if err != nil {
			return err
		}
		defer got.Close()
		for got.Next() {
			var tok, ct []byte
			if err := got.Scan(&tok, &ct); err != nil {
				return err
			}
			r := Row{CT: ct, DEKVersion: version}
			if len(tok) != len(r.Token) || len(ct) != pg.PanCTLen {
				return errors.New("a row is not the shape the schema gives it")
			}
			copy(r.Token[:], tok)
			rows = append(rows, r)
		}
		return got.Err()
	})
	if err != nil {
		return nil, false, fmt.Errorf("vaultstore: sampling DEK v%d: %w", version, err)
	}
	if !ok {
		return nil, false, nil
	}
	return rows, true, nil
}
