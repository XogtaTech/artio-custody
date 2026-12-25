package rotatesvc

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/tokenizesvc/keyversions"
)

// ErrNotNext means a rotation was told to build under a k_index that is no newer one.
var ErrNotNext = errors.New("rotatesvc: the next index needs a new k_index")

// VaultID reads which vault this database is.
func VaultID(ctx context.Context, pool *pgxpool.Pool) (string, error) {
	var id string
	if err := pool.QueryRow(ctx, `SELECT vault_id::text FROM custody_vault`).Scan(&id); err != nil {
		return "", fmt.Errorf("rotatesvc: reading which vault this is (a database from before key custody needs `tok-schemagen -key-custody`): %w", err)
	}
	return id, nil
}

// recordKeyCheck writes what the new generation's k_index makes of a number
// that is no card, or finds that the generation was begun with another key. The
// swap and a rollback rename the table, which keeps its oid, so the tokenize
// service finds the right check under whichever generation is live. Rows that are there
// with no check are proved first.
func (r *Rotator) recordKeyCheck(ctx context.Context) error {
	h := r.k2.Clone()
	want := h.Sum(index.CheckPAN)
	if err := r.isNext(ctx, want); err != nil {
		return err
	}
	var got []byte
	err := r.pool.QueryRow(ctx, `SELECT check_hmac FROM index_key_check WHERE generation = $1::regclass::oid`, r.cfg.V2Table).Scan(&got)
	var pgErr *pgconn.PgError
	switch {
	case errors.As(err, &pgErr) && pgErr.Code == "42P01": // undefined_table
		return errors.New("rotatesvc: this database has no index_key_check, and a service started with the wrong k_index would not be refused: apply `tok-schemagen -key-custody`")
	case errors.Is(err, pgx.ErrNoRows):
		// Of an empty table, no cards at all are the proof.
		if _, err := r.Prove(ctx, r.cfg.V2Table, 1000, func(pans [][]byte) ([]index.Key, error) {
			out := make([]index.Key, len(pans))
			return out, h.SumBatch(out, pans)
		}, r.k2Key.Version); err != nil {
			return fmt.Errorf("%s was begun with another k_index than -k2-version names now: %w", r.cfg.V2Table, err)
		}
		return nil
	case err != nil:
		return fmt.Errorf("rotatesvc: reading the new k_index's check: %w", err)
	}
	if !bytes.Equal(got, want[:]) {
		return fmt.Errorf("rotatesvc: %s was begun with another k_index than -k2-version names now", r.cfg.V2Table)
	}
	return keyversions.Record(ctx, r.pool, keyversions.Index, r.k2Key.Version(), want[:], true)
}

// isNext refuses a k_index for the next index that is not a new one: the live index's own,
// one with a lower number, a retired one, or a number that is another key's.
func (r *Rotator) isNext(ctx context.Context, check index.Key) error {
	v := r.k2Key.Version()
	var live []byte
	err := r.pool.QueryRow(ctx, `SELECT check_hmac FROM index_key_check WHERE generation = $1::regclass::oid`, r.cfg.V1Table).Scan(&live)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "42P01" {
			return keyversions.ErrNoTable
		}
		return fmt.Errorf("rotatesvc: reading the live k_index's check: %w", err)
	}
	if bytes.Equal(live, check[:]) {
		return fmt.Errorf("%w: k_index v%d is the one %s has now", ErrNotNext, v, r.cfg.V1Table)
	}
	now, err := keyversions.OfIndex(ctx, r.pool, r.cfg.V1Table)
	if err != nil {
		return err
	}
	if v <= now {
		return fmt.Errorf("%w: %s has k_index v%d now, and v%d is an older one", ErrNotNext, r.cfg.V1Table, now, v)
	}
	return keyversions.Compare(ctx, r.pool, keyversions.Index, v, check[:], true)
}
