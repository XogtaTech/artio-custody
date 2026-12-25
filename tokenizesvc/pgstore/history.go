package pgstore

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/token"
)

// ErrOtherHistory means the shards have mappings that this database does not. It lost rows
// that they were written from, by a failover to a standby that was behind or by an older
// copy put back, or its index was built with another k_index. A card would be answered with
// a token that no vault opens.
var ErrOtherHistory = errors.New("pgstore: the shards are not of this database's history")

// Shards is what CheckHistory asks shards that were just opened.
type Shards interface {
	Extent() (watermark, mappings int64)
	Lookup(index.Key) (token.Token, bool)
}

// CheckHistory is ErrOtherHistory if the shards have what the index lacks. Their last row
// has to be there, with the token and the index value they have for it. If the database also
// recorded a compaction as far as theirs, it has every row before that as well, because the
// record was written after them. If it did not, a compaction was cut short before the
// record, or the record is among what was lost: then the rows are counted.
func (s *Store) CheckHistory(ctx context.Context, shards Shards) error {
	last, mappings := shards.Extent()
	if last == 0 && mappings == 0 {
		return nil
	}
	var rawKey, rawTok []byte
	err := s.pool.QueryRow(ctx, fmt.Sprintf(`SELECT pan_hmac, token FROM %s WHERE token_id = $1`, s.table), last).Scan(&rawKey, &rawTok)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("%w: they were written up to token_id %d, and there is no such row", ErrOtherHistory, last)
	}
	if err != nil {
		return fmt.Errorf("pgstore: reading the shards' last row: %w", err)
	}
	row, err := toResult(rawKey, rawTok, last, false)
	if err != nil {
		return err
	}
	if tok, ok := shards.Lookup(row.Key); !ok || tok != row.Token {
		return fmt.Errorf("%w: the row with token_id %d, their last one, is another card's", ErrOtherHistory, last)
	}
	recorded, err := s.Watermark(ctx)
	if err != nil || recorded >= last {
		return err
	}
	var rows int64
	if err := s.pool.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE token_id <= $1`, s.table), last).Scan(&rows); err != nil {
		return fmt.Errorf("pgstore: counting the rows the shards were written from: %w", err)
	}
	if rows < mappings {
		return fmt.Errorf("%w: they have %d mappings up to token_id %d, and it has %d rows", ErrOtherHistory, mappings, last, rows)
	}
	return nil
}
