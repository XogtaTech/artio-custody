// Package pgstore is the tokenize service's access to the system of record.
//
// Postgres is the authority, not the shards. Section 5:
//
//	The UNIQUE(pan_hmac) constraint is the backstop, which is why Postgres and
//	not parquet is the authority.
//
// Everything here is batched. At the rates in section 11 a per-row round trip
// would dominate, and section 9's replication economics depend on commits being
// amortised across the batch rather than paid per row.
package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/core/token"
)

// Store wraps a connection pool.
type Store struct {
	pool       *pgxpool.Pool
	partitions int
	table      string

	// indexOID is the index table this store is pinned to, or 0 (PinIndex).
	indexOID int64

	// skipReplicationGate is set only through AllowUnreplicated. See
	// replication.go for why it is not a Config field: it should be visible at
	// the call site that accepts the risk, not buried in a struct literal.
	skipReplicationGate bool

	// began is the server this process read its rows from (Begin), or nil.
	began *server

	standbys *standbyProofs // see standby.go
}

// ReplicationGateEnabled reports whether the assignment path will require a
// confirmed synchronous standby.
func (s *Store) ReplicationGateEnabled() bool { return !s.skipReplicationGate }

// Config parameterises a Store.
type Config struct {
	// Partitions must match the schema and the shard count. A mismatch means
	// a worker sorts for one boundary and writes across two.
	Partitions int

	// Table is the hot table name. Rotation runs against pan_index_v2 during
	// the Phase A build in section 10.1, so this is not a constant.
	Table string
}

// New wraps an existing pool.
func New(pool *pgxpool.Pool, cfg Config) (*Store, error) {
	if cfg.Partitions < 1 {
		return nil, fmt.Errorf("pgstore: partitions must be at least 1, got %d", cfg.Partitions)
	}
	if cfg.Table == "" {
		cfg.Table = "pan_index"
	}
	if err := pg.CheckIdentifier("hot table", cfg.Table); err != nil {
		return nil, fmt.Errorf("pgstore: %w", err)
	}
	return &Store{pool: pool, partitions: cfg.Partitions, table: cfg.Table, standbys: &standbyProofs{}}, nil
}

// Pool exposes the underlying pool for the caller's own health checks.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Assignment is one new mapping to be recorded.
type Assignment struct {
	Key   index.Key
	Token token.Token
}

// Result carries what the database decided for one key.
type Result struct {
	Key index.Key

	// Token is what the key actually maps to. For a key that lost a race it is
	// the winner's token, not the one this caller proposed.
	Token token.Token

	// TokenID is the assignment sequence number, which feeds the delta.
	TokenID int64

	// Assigned is false when the key already existed — either from an earlier
	// batch or from a concurrent worker.
	Assigned bool
}

// Assign records new mappings and returns the authoritative token for each.
//
// This is the concurrency mechanism from section 5:
//
//	INSERT ... ON CONFLICT (pan_hmac) DO NOTHING RETURNING token, and
//	re-select on an empty return.
//
// Two workers racing on the same new PAN both call this; one insert wins and
// the other's key comes back from the re-select with the winner's token. Both
// callers then emit the same token, which is what makes the batch idempotent
// and a partial batch resumable rather than corrupt.
//
// Every assignment must already exist in the vault. The vault's PRIMARY KEY
// (token) is the global no-token-twice backstop, and a row here without its
// vault counterpart is an orphan — a token in a caller's hands that can never
// be detokenized. Write the vault first; a vault row with no index entry is
// merely a wasted token.
func (s *Store) Assign(ctx context.Context, batchID int64, assignments []Assignment) ([]Result, error) {
	if len(assignments) == 0 {
		return nil, nil
	}

	keys := make([][]byte, len(assignments))
	tokens := make([][]byte, len(assignments))
	for i, a := range assignments {
		k, t := a.Key, a.Token
		if t.IsZero() {
			return nil, fmt.Errorf("pgstore: assignment %d carries the reserved zero token", i)
		}
		keys[i] = k[:]
		tokens[i] = t[:]
	}

	// One statement for the whole batch. unnest turns the arrays into rows, so
	// this is a single round trip regardless of batch size.
	//
	// The comparison of the table with the pinned one is in the statement and not
	// before it: the insert has the table locked by then, and a rotation's rename
	// waits for that lock.
	insertSQL := fmt.Sprintf(`
		INSERT INTO %s (pan_hmac, token, batch_id)
		SELECT k, t, $3
		FROM unnest($1::bytea[], $2::bytea[]) AS a(k, t)
		WHERE $4::bigint IN (0, '%s'::regclass::oid::bigint)
		ON CONFLICT (pan_hmac) DO NOTHING
		RETURNING token_id, pan_hmac, token`, s.table, s.table)

	results := make([]Result, 0, len(assignments))
	seen := make(map[index.Key]struct{}, len(assignments))

	rows, err := s.pool.Query(ctx, insertSQL, keys, tokens, batchID, s.indexOID)
	if err != nil {
		return nil, fmt.Errorf("pgstore: insert batch of %d: %w", len(assignments), err)
	}
	for rows.Next() {
		var (
			tokenID int64
			rawKey  []byte
			rawTok  []byte
		)
		if err := rows.Scan(&tokenID, &rawKey, &rawTok); err != nil {
			rows.Close()
			return nil, fmt.Errorf("pgstore: scanning insert result: %w", err)
		}
		r, err := toResult(rawKey, rawTok, tokenID, true)
		if err != nil {
			rows.Close()
			return nil, err
		}
		seen[r.Key] = struct{}{}
		results = append(results, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("pgstore: insert batch: %w", err)
	}

	// Anything the insert did not return already existed. Re-select those, in
	// one statement rather than one per key.
	var missing [][]byte
	for _, a := range assignments {
		if _, ok := seen[a.Key]; !ok {
			k := a.Key
			missing = append(missing, k[:])
		}
	}
	if len(missing) == 0 {
		return results, nil
	}

	selectSQL := fmt.Sprintf(
		`SELECT token_id, pan_hmac, token FROM %s WHERE pan_hmac = ANY($1::bytea[])`, s.table)

	rows, err = s.pool.Query(ctx, selectSQL, missing)
	if err != nil {
		return nil, fmt.Errorf("pgstore: re-selecting %d existing keys: %w", len(missing), err)
	}
	defer rows.Close()

	found := 0
	for rows.Next() {
		var (
			tokenID int64
			rawKey  []byte
			rawTok  []byte
		)
		if err := rows.Scan(&tokenID, &rawKey, &rawTok); err != nil {
			return nil, fmt.Errorf("pgstore: scanning re-select: %w", err)
		}
		r, err := toResult(rawKey, rawTok, tokenID, false)
		if err != nil {
			return nil, err
		}
		results = append(results, r)
		found++
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("pgstore: re-select: %w", err)
	}

	// A key that neither inserted nor re-selected has vanished between two
	// statements. That should be impossible — nothing deletes from this table
	// — so treat it as corruption rather than as a miss, which would mint a
	// duplicate token on the retry.
	if found != len(missing) {
		if err := s.replacedIndex(ctx); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("pgstore: %d keys neither inserted nor found on re-select; "+
			"the hot table is not behaving as append-only", len(missing)-found)
	}
	return results, nil
}

func toResult(rawKey, rawTok []byte, tokenID int64, assigned bool) (Result, error) {
	var r Result
	if len(rawKey) != index.Len {
		return r, fmt.Errorf("pgstore: pan_hmac is %d bytes, want %d", len(rawKey), index.Len)
	}
	if len(rawTok) != token.Len {
		return r, fmt.Errorf("pgstore: token is %d bytes, want %d", len(rawTok), token.Len)
	}
	copy(r.Key[:], rawKey)
	copy(r.Token[:], rawTok)
	r.TokenID = tokenID
	r.Assigned = assigned
	return r, nil
}

// Lookup resolves keys that the shard store missed, for the API path.
func (s *Store) Lookup(ctx context.Context, keys []index.Key) (map[index.Key]token.Token, error) {
	if len(keys) == 0 {
		return nil, nil
	}
	raw := make([][]byte, len(keys))
	for i := range keys {
		k := keys[i]
		raw[i] = k[:]
	}

	sql := fmt.Sprintf(
		`SELECT pan_hmac, token FROM %s WHERE pan_hmac = ANY($1::bytea[])`, s.table)
	rows, err := s.pool.Query(ctx, sql, raw)
	if err != nil {
		return nil, fmt.Errorf("pgstore: lookup: %w", err)
	}
	defer rows.Close()

	out := make(map[index.Key]token.Token, len(keys))
	for rows.Next() {
		var rawKey, rawTok []byte
		if err := rows.Scan(&rawKey, &rawTok); err != nil {
			return nil, fmt.Errorf("pgstore: scanning lookup: %w", err)
		}
		r, err := toResult(rawKey, rawTok, 0, false)
		if err != nil {
			return nil, err
		}
		out[r.Key] = r.Token
	}
	return out, rows.Err()
}

// Watermark reads the delta boundary.
func (s *Store) Watermark(ctx context.Context) (int64, error) {
	var w int64
	err := s.pool.QueryRow(ctx, `SELECT token_id FROM delta_watermark WHERE id`).Scan(&w)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, errors.New("pgstore: delta_watermark is empty; the schema was not fully applied")
	}
	if err != nil {
		return 0, fmt.Errorf("pgstore: reading watermark: %w", err)
	}
	return w, nil
}

// AdvanceWatermark records a completed compaction.
//
// Only ever forward. A watermark that moves backwards re-reads rows harmlessly;
// one that moves forward past what the shards actually contain silently drops
// mappings out of the lookup structure entirely, and the next appearance of
// those PANs mints duplicates.
//
// And only on the server the rows came from. Recorded on the one after a failover, it would
// say of rows that are lost that they are there, and no later start would look.
func (s *Store) AdvanceWatermark(ctx context.Context, w int64) error {
	var began *time.Time
	if s.began != nil {
		began = &s.began.started
	}
	tag, err := s.pool.Exec(ctx,
		`UPDATE delta_watermark SET token_id = $1, compacted_at = now()
		 WHERE id AND token_id <= $1 AND ($2::timestamptz IS NULL OR $2 = pg_postmaster_start_time())`, w, began)
	if err != nil {
		return fmt.Errorf("pgstore: advancing watermark to %d: %w", w, err)
	}
	if tag.RowsAffected() == 0 {
		if err := s.Still(ctx); err != nil {
			return err
		}
		current, _ := s.Watermark(ctx)
		return fmt.Errorf("pgstore: refusing to move the watermark from %d back to %d", current, w)
	}
	return nil
}

// RowsAfter implements shard.RowSource.
//
// This is the delta reconstruction from section 8: on restart the service reads
// the watermark and replays everything above it. Skipping this, or replaying
// from the wrong watermark, means the system silently re-tokenizes PANs it
// already knows.
func (s *Store) RowsAfter(after int64, fn func(tokenID int64, k index.Key, t token.Token) error) error {
	// A background context rather than a request-scoped one: this runs at
	// startup and must complete before the service accepts work.
	ctx := context.Background()

	sql := fmt.Sprintf(
		`SELECT token_id, pan_hmac, token FROM %s WHERE token_id > $1 ORDER BY token_id`, s.table)
	rows, err := s.pool.Query(ctx, sql, after)
	if err != nil {
		return fmt.Errorf("pgstore: reading rows after %d: %w", after, err)
	}
	defer rows.Close()

	for rows.Next() {
		var (
			tokenID int64
			rawKey  []byte
			rawTok  []byte
		)
		if err := rows.Scan(&tokenID, &rawKey, &rawTok); err != nil {
			return fmt.Errorf("pgstore: scanning delta row: %w", err)
		}
		r, err := toResult(rawKey, rawTok, tokenID, false)
		if err != nil {
			return err
		}
		if err := fn(tokenID, r.Key, r.Token); err != nil {
			return err
		}
	}
	return rows.Err()
}

// MaxTokenID returns the current high water mark of the sequence, for recording
// a compaction boundary.
func (s *Store) MaxTokenID(ctx context.Context) (int64, error) {
	var w *int64
	sql := fmt.Sprintf(`SELECT max(token_id) FROM %s`, s.table)
	if err := s.pool.QueryRow(ctx, sql).Scan(&w); err != nil {
		return 0, fmt.Errorf("pgstore: reading max token_id: %w", err)
	}
	if w == nil {
		return 0, nil
	}
	return *w, nil
}
