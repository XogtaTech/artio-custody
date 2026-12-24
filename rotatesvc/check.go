package rotatesvc

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/index"
)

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
// service finds the right check under whichever generation is live.
func (r *Rotator) recordKeyCheck(ctx context.Context) error {
	want := r.k2.Clone().Sum(index.CheckPAN)
	var got []byte
	err := r.pool.QueryRow(ctx, `
		WITH new AS (INSERT INTO index_key_check (generation, check_hmac) VALUES ($1::regclass::oid, $2)
		             ON CONFLICT (generation) DO NOTHING RETURNING check_hmac)
		SELECT check_hmac FROM new
		UNION ALL SELECT check_hmac FROM index_key_check WHERE generation = $1::regclass::oid LIMIT 1`,
		r.cfg.V2Table, want[:]).Scan(&got)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "42P01" { // undefined_table
		r.log.Warn("this database has no index_key_check, so a service started with the wrong k_index would not be refused; apply `tok-schemagen -key-custody`")
		return nil
	}
	if err != nil {
		return fmt.Errorf("rotatesvc: recording the new k_index's check: %w", err)
	}
	if !bytes.Equal(got, want[:]) {
		return fmt.Errorf("rotatesvc: %s was begun with another k_index than -k2-version names now", r.cfg.V2Table)
	}
	return nil
}
