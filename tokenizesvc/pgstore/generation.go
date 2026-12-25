package pgstore

import (
	"context"
	"errors"
	"fmt"

	"github.com/xogtatech/artio-custody/core/pg"
)

// ErrIndexReplaced means the index table is another than the one this service
// started on: a rotation swapped in the generation built under the new k_index.
// This service computes values under the old one, so a card it assigned now would
// go into the new index where nothing will find it again.
var ErrIndexReplaced = errors.New("pgstore: a rotation replaced the index since this service started; " +
	"restart hmacsvc and this service on the new k_index, without the dual-write flags")

// PinIndex ties the store to the index table as it is now. The rename of a
// rotation gives the name to another table, and Assign then refuses.
func (s *Store) PinIndex(ctx context.Context) error {
	if err := s.pool.QueryRow(ctx, `SELECT $1::text::regclass::oid::bigint`, s.table).Scan(&s.indexOID); err != nil {
		return fmt.Errorf("pgstore: reading which table %s is: %w", s.table, err)
	}
	return nil
}

// RequireDualWriteTable refuses to start a dual write into a table that is not
// there: the rotation it was for has swapped, and the live index is the new one.
func (s *Store) RequireDualWriteTable(ctx context.Context, table string) error {
	if err := pg.CheckIdentifier("dual-write table", table); err != nil {
		return fmt.Errorf("pgstore: %w", err)
	}
	var there bool
	if err := s.pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&there); err != nil {
		return fmt.Errorf("pgstore: looking for %s: %w", table, err)
	}
	if !there {
		return fmt.Errorf("pgstore: the dual-write table %s does not exist. After a rotation's swap it is the live index: "+
			"start hmacsvc on the new k_index, and this service without the dual-write flags", table)
	}
	return nil
}

// replacedIndex reports ErrIndexReplaced if the pinned table is no longer the
// index.
func (s *Store) replacedIndex(ctx context.Context) error {
	if s.indexOID == 0 {
		return nil
	}
	var now int64
	if err := s.pool.QueryRow(ctx, `SELECT $1::text::regclass::oid::bigint`, s.table).Scan(&now); err != nil {
		return fmt.Errorf("pgstore: reading which table %s is: %w", s.table, err)
	}
	if now != s.indexOID {
		return ErrIndexReplaced
	}
	return nil
}
