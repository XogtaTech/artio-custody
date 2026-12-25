package keycustody

import (
	"bytes"
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-keyring/kms/set"
)

// Needed is whether anything in the vault's database is still under a key: a card
// sealed with that DEK, or an index built with that k_index. The index does not record a
// version. It has what its own k_index makes of a number that is no card, so the key is
// needed to ask, and an index without that answer counts as one that needs it.
func Needed(ctx context.Context, db *pgxpool.Pool, n set.Key, key []byte) (needed bool, err error) {
	if n.Kind == string(keys.PurposeDEK) {
		if err := db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM vault WHERE dek_version = $1)`, n.Version).Scan(&needed); err != nil {
			return true, fmt.Errorf("asking for cards under %s: %w", n, err)
		}
		return needed, nil
	}
	ring, err := keys.NewRing(keys.PurposeIndex, false)
	if err != nil {
		return true, err
	}
	k, err := ring.Load(keys.PurposeIndex, n.Version, bytes.Clone(key))
	if err != nil {
		return true, err
	}
	defer func() { _ = k.Destroy() }()
	h, err := index.NewHasher(k)
	if err != nil {
		return true, err
	}
	want := h.Sum(index.CheckPAN)
	rows, err := db.Query(ctx, `SELECT c.check_hmac
		FROM unnest(ARRAY['pan_index', 'pan_index_v1', 'pan_index_v2']) t
		LEFT JOIN index_key_check c ON c.generation = to_regclass(t)::oid
		WHERE to_regclass(t) IS NOT NULL`)
	if err != nil {
		return true, fmt.Errorf("asking which k_index the index has: %w", err)
	}
	checks, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return true, fmt.Errorf("asking which k_index the index has: %w", err)
	}
	for _, c := range checks {
		needed = needed || c == nil || bytes.Equal(c, want[:])
	}
	return needed || len(checks) == 0, nil
}
