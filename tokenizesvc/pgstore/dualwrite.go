package pgstore

import (
	"context"
	"fmt"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/core/token"
)

// Dual-write, from rotation step A2.
//
//	Enable dual-write — new assignments write HMAC(k1, PAN) and HMAC(k2, PAN).
//	Cheap: the PAN is in hand at assignment time, no vault read.
//
// Without it, a rotation has to be run against a quiesced system: the crypto
// pass rebuilds everything at or below the watermark, and anything assigned
// after it exists only in the live generation. The verification gate catches
// that — the row counts differ — so the failure is loud rather than silent, but
// it turns Phase A from "online with full rollback available throughout" into a
// window.
//
// # The token_id must match
//
// The verification gate compares sum(token_id) between generations, and the
// swap renames v2 into place with its sequence advanced past the migrated
// range. Both only work if a mapping carries the same token_id in both
// generations, so the secondary insert overrides the identity column rather
// than letting it generate a fresh value.

// SecondaryRow is one mapping as it appears in the generation being built.
type SecondaryRow struct {
	// TokenID must be the id the primary generation assigned.
	TokenID int64

	// Key is the pan_hmac under the new k_index version.
	Key index.Key

	// Token is unchanged. Section 10: tokens are immutable for life, and
	// rotation never touches them.
	Token token.Token
}

// WriteSecondary records mappings in the generation being built.
//
// Called immediately after Assign, with the token_ids Assign returned. It is
// idempotent: a retried batch conflicts on the primary key and does nothing,
// which matters because the assignment path as a whole is resumable rather than
// transactional.
//
// A failure here does not invalidate the primary assignment — the mapping is
// real and the token is correct. What it costs is a gap in the generation being
// built, which the verification gate at B3 will refuse to swap on.
func (s *Store) WriteSecondary(ctx context.Context, table string, batchID int64, rows []SecondaryRow) error {
	if len(rows) == 0 {
		return nil
	}
	if err := pg.CheckIdentifier("dual-write table", table); err != nil {
		return fmt.Errorf("pgstore: %w", err)
	}

	ids := make([]int64, len(rows))
	hmacs := make([][]byte, len(rows))
	tokens := make([][]byte, len(rows))
	for i, r := range rows {
		if r.Token.IsZero() {
			return fmt.Errorf("pgstore: secondary row %d carries the reserved zero token", i)
		}
		k, t := r.Key, r.Token
		ids[i] = r.TokenID
		hmacs[i] = k[:]
		tokens[i] = t[:]
	}

	sql := fmt.Sprintf(`
		INSERT INTO %s (token_id, pan_hmac, token, batch_id)
		OVERRIDING SYSTEM VALUE
		SELECT i, h, t, $4
		FROM unnest($1::bigint[], $2::bytea[], $3::bytea[]) AS a(i, h, t)
		ON CONFLICT DO NOTHING`, table)

	if _, err := s.pool.Exec(ctx, sql, ids, hmacs, tokens, batchID); err != nil {
		return fmt.Errorf("pgstore: dual-writing %d rows to %s: %w", len(rows), table, err)
	}
	return nil
}
