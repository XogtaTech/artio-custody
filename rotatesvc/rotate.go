// Package rotatesvc rotates k_index — the full recompute from section 10.
//
// # Why this is its own module
//
// Section 10 is explicit that this job is the one place the capability split
// does not hold:
//
//	Without an enclave this job needs decrypt-DEK and k_index simultaneously —
//	exactly the combination the capability split in section 4 exists to
//	prevent, running over every card you hold.
//
// Every other component in this repository is built so that it cannot hold both
// keys. hmacsvc's ring permits only k_index; vaultsvc's permits only the DEK;
// the tokenize service holds neither; the gateway is checked by an import-graph
// test. This module deliberately holds both, because there is no other way to
// compute HMAC(k2, PAN) for 500M cards whose PANs exist only as ciphertext.
//
// That is why it is a separate module and a separate short-lived binary rather
// than a mode of an existing service. The exception should be visible in the
// dependency graph, run on the crypto node, and end when the job ends.
//
// # Why a swap does not work
//
// You cannot compute HMAC(k2, PAN) from HMAC(k1, PAN). The only input that
// produces the v2 value is the PAN itself. A create-old-key / create-new-key /
// swap rotation therefore never completes: old entries stay frozen under k1
// forever, k1 stays live because it still serves 99% of lookups, and you have
// doubled the index machinery while retiring nothing.
//
// Full recompute from the vault is the only approach that migrates old entries
// and lets k1 actually be destroyed.
//
// # What this does about plaintext
//
// The design's controls, in the absence of an enclave: run on the crypto node
// that already holds the DEK, stream one row at a time, zeroize, never stage to
// disk. All four are implemented here. A PAN exists only in a per-worker packed
// buffer that is cleared after every row, and nothing in this package writes a
// plaintext PAN anywhere.
package rotatesvc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"runtime"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/gcmsiv"
	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/pan"
	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/core/shard"
	"github.com/xogtatech/artio-custody/core/token"
)

var (
	// ErrUniqueViolation is a hard stop, not a skipped row.
	//
	// Section 10.1: "A unique-constraint violation at A5 is a hard stop, not a
	// skipped row." Two distinct PANs colliding under k2, or a bug producing
	// duplicate values, means the v2 generation would map two cards to one
	// token. Continuing past it is how a rotation corrupts an index quietly.
	ErrUniqueViolation = errors.New("rotatesvc: unique violation")

	// ErrOrphanedMapping means a pan_index row has no vault row, so its PAN
	// cannot be recovered and its v2 value cannot be computed.
	ErrOrphanedMapping = errors.New("rotatesvc: mapping has no vault row")
)

// Config parameterises a rotation.
type Config struct {
	// V1Table and V2Table name the two generations. The v2 table is built
	// alongside the live one and renamed at cutover — section 10.1 phase B.
	V1Table string
	V2Table string

	// VaultTable holds the ciphertext the PANs come from.
	VaultTable string

	// Partitions must match both generations and the shard count.
	Partitions int

	// Workers splits the token_id space. Section 11: "Rotation crypto pass:
	// partition by token_id range — decrypt, HMAC, emit — no shared state."
	Workers int

	// BatchSize bounds rows read and written at once. It also bounds how many
	// ciphertexts are in memory; plaintext is always one row per worker.
	BatchSize int

	// ShardDir, when set, receives the v2 shard generation built from the same
	// pass. Section 10.1 step A4: "From that single pass, emit both the
	// Postgres v2 load and the v2 shard sort input — avoids a second full read
	// and halves temp space."
	ShardDir string

	// LockTimeout is how long Verify waits for writes under way to end, each time,
	// and RetryFor for how long it tries: new writes wait behind it.
	LockTimeout, RetryFor time.Duration

	// Settled is asked at the start of every step that writes, and again before anything
	// is dropped: whether a commit is confirmed by a standby that will still have it after
	// a failover (pgstore.Store.RequireSynchronousReplication). It is required.
	Settled func(context.Context) error

	Logger *slog.Logger
}

var indexName = regexp.MustCompile(`^pan_index_v[1-9][0-9]*$`)

func (c *Config) setDefaults() error {
	if c.LockTimeout <= 0 {
		c.LockTimeout = 2 * time.Second
	}
	if c.RetryFor <= 0 {
		c.RetryFor = 5 * time.Minute
	}
	if c.V1Table == "" {
		c.V1Table = "pan_index"
	}
	if c.V2Table == "" {
		c.V2Table = "pan_index_v2"
	}
	if c.VaultTable == "" {
		c.VaultTable = "vault"
	}
	if c.V1Table == c.V2Table {
		return fmt.Errorf("rotatesvc: both generations are named %q", c.V1Table)
	}
	// Every query in this package interpolates these names, so they are
	// validated before any of them runs. This tool holds both keys; it should
	// not be the one that executes arbitrary SQL because a flag was wrong.
	for what, name := range map[string]string{
		"v1 table": c.V1Table, "v2 table": c.V2Table, "vault table": c.VaultTable,
	} {
		if err := pg.CheckIdentifier(what, name); err != nil {
			return fmt.Errorf("rotatesvc: %w", err)
		}
	}
	if c.Settled == nil {
		return errors.New("rotatesvc: nothing says whether the standby can be trusted (Config.Settled)")
	}
	// Whether a k_index is still needed is asked of the indexes with these names.
	if !indexName.MatchString(c.V2Table) || c.V1Table != "pan_index" || c.V2Table == c.V1Table+"_v1" {
		return fmt.Errorf("rotatesvc: the live index is pan_index, and the next one pan_index_v<number>, from 2 on; not %q and %q", c.V1Table, c.V2Table)
	}
	if c.Partitions < 1 {
		return fmt.Errorf("rotatesvc: partitions must be at least 1, got %d", c.Partitions)
	}
	if c.Workers <= 0 {
		c.Workers = runtime.GOMAXPROCS(0)
	}
	if c.BatchSize <= 0 {
		c.BatchSize = 5000
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return nil
}

// Rotator runs the recompute.
//
// It holds both keys for its lifetime, which is the deliberate exception
// documented in the package comment. Destroy releases them, and every caller
// must defer it.
type Rotator struct {
	cfg   Config
	pool  *pgxpool.Pool
	dek   *Keyset
	k2    *index.Hasher
	k2Key *keys.Key
	log   *slog.Logger

	verified int64 // up to which token_id Verify found the two alike
}

// Keyset gives the rotator read access to every DEK version the vault still
// references. Rotation reads rows written under any of them.
type Keyset struct {
	aeads map[int]*gcmsiv.AEAD
	keys  []*keys.Key
}

// NewKeyset builds a decrypt-only keyset from DEK versions.
func NewKeyset(dekKeys ...*keys.Key) (*Keyset, error) {
	if len(dekKeys) == 0 {
		return nil, errors.New("rotatesvc: at least one DEK version is required")
	}
	ks := &Keyset{aeads: make(map[int]*gcmsiv.AEAD, len(dekKeys))}
	for _, k := range dekKeys {
		if k.Purpose() != keys.PurposeDEK {
			return nil, fmt.Errorf("rotatesvc: keyset needs %q, got %q",
				keys.PurposeDEK, k.Purpose())
		}
		aead, err := gcmsiv.New(k.Bytes())
		if err != nil {
			return nil, fmt.Errorf("rotatesvc: DEK v%d: %w", k.Version(), err)
		}
		ks.aeads[k.Version()] = aead
		ks.keys = append(ks.keys, k)
	}
	return ks, nil
}

func (ks *Keyset) aead(version int) (*gcmsiv.AEAD, error) {
	a, ok := ks.aeads[version]
	if !ok {
		return nil, fmt.Errorf("rotatesvc: DEK v%d is not loaded; rotation cannot "+
			"read rows written under it", version)
	}
	return a, nil
}

// Destroy zeroizes every DEK in the set.
func (ks *Keyset) Destroy() error {
	var firstErr error
	for _, k := range ks.keys {
		if err := k.Destroy(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	ks.aeads = nil
	return firstErr
}

// New builds a Rotator.
//
// k2 is the new k_index. The old one is not needed: the v1 values are already
// in the table, and nothing here recomputes them.
func New(cfg Config, pool *pgxpool.Pool, dek *Keyset, k2 *keys.Key) (*Rotator, error) {
	if err := cfg.setDefaults(); err != nil {
		return nil, err
	}
	if pool == nil || dek == nil || k2 == nil {
		return nil, errors.New("rotatesvc: pool, DEK keyset and k2 are all required")
	}
	hasher, err := index.NewHasher(k2)
	if err != nil {
		return nil, fmt.Errorf("rotatesvc: k2: %w", err)
	}
	return &Rotator{cfg: cfg, pool: pool, dek: dek, k2: hasher, k2Key: k2, log: cfg.Logger}, nil
}

// Destroy zeroizes both keys. Defer it immediately after New.
//
// Section 11's key window applies here with more force than anywhere else: this
// process is the only one that ever holds the combination, so the window should
// be as short as the job.
func (r *Rotator) Destroy() error {
	var firstErr error
	if err := r.dek.Destroy(); err != nil {
		firstErr = err
	}
	if err := r.k2Key.Destroy(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// settled refuses a step while a failover could undo it.
func (r *Rotator) settled(ctx context.Context) error {
	if err := r.cfg.Settled(ctx); err != nil {
		return fmt.Errorf("rotatesvc: nothing was changed: %w", err)
	}
	return nil
}

// BuildStats reports what Phase A did.
type BuildStats struct {
	Watermark  int64
	Rows       int64
	Batches    int64
	Duration   time.Duration
	ShardsPath string
}

// Watermark records the boundary between the bulk build and dual-write.
//
// Section 10.1 step A1. Everything at or below it is rebuilt by the crypto pass;
// everything above it must be covered by dual-write, and reconciled by the
// final catch-up inside the window.
func (r *Rotator) Watermark(ctx context.Context) (int64, error) {
	var w *int64
	sql := fmt.Sprintf(`SELECT max(token_id) FROM %s`, r.cfg.V1Table)
	if err := r.pool.QueryRow(ctx, sql).Scan(&w); err != nil {
		return 0, fmt.Errorf("rotatesvc: reading watermark: %w", err)
	}
	if w == nil {
		return 0, nil
	}
	return *w, nil
}

// Build runs Phase A: the crypto pass and the v2 load.
//
// It is safe to run with the system live and fully rolled back at any point —
// nothing here touches the v1 generation. Section 10.1: "Phase A runs online
// with full rollback available throughout, so its duration is an operational
// inconvenience rather than a risk."
//
// Resumable: rows already present in v2 are skipped, so an interrupted build
// picks up where it stopped rather than starting over.
func (r *Rotator) Build(ctx context.Context, watermark int64) (BuildStats, error) {
	start := time.Now()
	stats := BuildStats{Watermark: watermark}
	if err := r.settled(ctx); err != nil {
		return stats, err
	}

	r.log.Info("phase A: crypto pass starting",
		"watermark", watermark,
		"workers", r.cfg.Workers,
		"batch_size", r.cfg.BatchSize,
		"v2_table", r.cfg.V2Table)

	if err := r.recordKeyCheck(ctx); err != nil {
		return stats, err
	}

	// Shard writers, one per partition, fed from the same pass that loads
	// Postgres. Step A4 exists to avoid a second full read of 500M rows.
	var shards *shardBuilder
	if r.cfg.ShardDir != "" {
		// Said before the pass, and asked again when its files are written.
		if err := shard.CheckSettled(r.cfg.ShardDir); err != nil {
			return stats, err
		}
		var err error
		shards, err = newShardBuilder(r.cfg.ShardDir, r.cfg.Partitions, watermark)
		if err != nil {
			return stats, err
		}
		defer shards.abort() // no-op once finish succeeds
		stats.ShardsPath = r.cfg.ShardDir
		// What an earlier run loaded is skipped below, and belongs in the shards
		// all the same. On a first run there is none.
		if err := r.addLoaded(ctx, watermark, shards); err != nil {
			return stats, err
		}
	}

	var (
		mu       sync.Mutex
		rows     int64
		batches  int64
		firstErr error
		wg       sync.WaitGroup
	)

	// Partition by token_id range. Ranges are contiguous and disjoint, so no
	// two workers ever touch the same row and there is no shared state beyond
	// the counters.
	bounds := tokenIDBounds(watermark, r.cfg.Workers)

	for w := 0; w < len(bounds)-1; w++ {
		lo, hi := bounds[w], bounds[w+1]

		wg.Add(1)
		// Each worker gets its own Hasher. index.Hasher carries HMAC state
		// between calls so that the key schedule is not rebuilt per row, which
		// makes it explicitly unsafe to share — Clone is the documented way to
		// fan it out, and sharing one panics inside crypto/hmac under load.
		hasher := r.k2.Clone()
		go func(lo, hi int64, h *index.Hasher) {
			defer wg.Done()
			n, b, err := r.buildRange(ctx, lo, hi, shards, h)

			mu.Lock()
			rows += n
			batches += b
			if err != nil && firstErr == nil {
				firstErr = err
			}
			mu.Unlock()
		}(lo, hi, hasher)
	}
	wg.Wait()

	stats.Rows = rows
	stats.Batches = batches
	stats.Duration = time.Since(start)

	if firstErr != nil {
		return stats, firstErr
	}

	if shards != nil {
		// A shard that lacks a row says its card is unknown.
		var loaded int64
		if err := r.pool.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s WHERE token_id <= $1`, r.cfg.V2Table), watermark).
			Scan(&loaded); err != nil {
			return stats, fmt.Errorf("rotatesvc: counting %s: %w", r.cfg.V2Table, err)
		}
		if n := shards.count(); n != loaded {
			return stats, fmt.Errorf("rotatesvc: the new shards would hold %d mappings and %s has %d up to token_id %d: "+
				"rows arrived during the pass; run build again", n, r.cfg.V2Table, loaded, watermark)
		}
		if err := shards.finish(); err != nil {
			return stats, err
		}
	}

	r.log.Info("phase A: crypto pass complete",
		"rows", stats.Rows, "duration", stats.Duration)
	return stats, nil
}

// addLoaded puts the rows an earlier run loaded into the shards.
func (r *Rotator) addLoaded(ctx context.Context, watermark int64, shards *shardBuilder) error {
	rows, err := r.pool.Query(ctx, fmt.Sprintf(`SELECT pan_hmac, token FROM %s WHERE token_id <= $1`, r.cfg.V2Table), watermark)
	if err != nil {
		return fmt.Errorf("rotatesvc: reading what was loaded: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var rawKey, rawTok []byte
		if err := rows.Scan(&rawKey, &rawTok); err != nil {
			return fmt.Errorf("rotatesvc: reading what was loaded: %w", err)
		}
		var k index.Key
		var t token.Token
		if len(rawKey) != len(k) || len(rawTok) != len(t) {
			return fmt.Errorf("rotatesvc: a row of %s is not the shape the schema gives it", r.cfg.V2Table)
		}
		copy(k[:], rawKey)
		copy(t[:], rawTok)
		shards.add(k, t)
	}
	return rows.Err()
}

// buildRange processes one half-open token_id range.
func (r *Rotator) buildRange(ctx context.Context, lo, hi int64, shards *shardBuilder, k2 *index.Hasher) (rows, batches int64, err error) {
	// One packed buffer per worker, reused and cleared after every row. This
	// is the "stream one row at a time, zeroize" control — a PAN exists here
	// and nowhere else, for the duration of two operations.
	var packed [pan.PackedLen]byte
	defer clear(packed[:])
	panBuf := make([]byte, 0, pan.MaxLen)
	defer pan.Zero(panBuf[:cap(panBuf)])

	cursor := lo
	for {
		// The join is what makes this a recompute rather than a swap: the v2
		// value can only come from the PAN, and the PAN only from the vault.
		//
		// NOT EXISTS against v2 makes the pass resumable — an interrupted run
		// does not redo work, and a rerun after a partial failure is cheap.
		sql := fmt.Sprintf(`
			SELECT p.token_id, p.token, p.batch_id, p.created_at, v.pan_ct, v.dek_version
			FROM %s p
			LEFT JOIN %s v ON v.token = p.token
			WHERE p.token_id >= $1 AND p.token_id < $2
			  AND NOT EXISTS (SELECT 1 FROM %s x WHERE x.token_id = p.token_id)
			ORDER BY p.token_id
			LIMIT $3`, r.cfg.V1Table, r.cfg.VaultTable, r.cfg.V2Table)

		queryRows, qerr := r.pool.Query(ctx, sql, cursor, hi, r.cfg.BatchSize)
		if qerr != nil {
			return rows, batches, fmt.Errorf("rotatesvc: reading range [%d,%d): %w", lo, hi, qerr)
		}

		type v2Row struct {
			tokenID   int64
			tok       token.Token
			key       index.Key
			batchID   int64
			createdAt time.Time
		}
		batch := make([]v2Row, 0, r.cfg.BatchSize)
		lastID := cursor

		for queryRows.Next() {
			var (
				tokenID   int64
				rawTok    []byte
				batchID   int64
				createdAt time.Time
				ct        []byte
				dekVer    *int32
			)
			if serr := queryRows.Scan(&tokenID, &rawTok, &batchID, &createdAt, &ct, &dekVer); serr != nil {
				queryRows.Close()
				return rows, batches, fmt.Errorf("rotatesvc: scanning row: %w", serr)
			}

			// A mapping with no vault row cannot be rebuilt: its PAN is gone,
			// so its v2 value is uncomputable. That is the orphan case from
			// section 9, and it is a hard stop — silently dropping the row
			// would lose a card's mapping in the new generation.
			if ct == nil || dekVer == nil {
				queryRows.Close()
				var t token.Token
				copy(t[:], rawTok)
				return rows, batches, fmt.Errorf("%w: token_id %d (token %v)",
					ErrOrphanedMapping, tokenID, t)
			}

			var tok token.Token
			copy(tok[:], rawTok)

			aead, aerr := r.dek.aead(int(*dekVer))
			if aerr != nil {
				queryRows.Close()
				return rows, batches, aerr
			}

			nonce := tok.Nonce()
			pt, oerr := aead.Open(nil, nonce[:], ct, nil)
			if oerr != nil {
				queryRows.Close()
				return rows, batches, fmt.Errorf("rotatesvc: token_id %d failed to "+
					"authenticate under DEK v%d: %w", tokenID, *dekVer, oerr)
			}
			copy(packed[:], pt)
			clear(pt)

			panBuf = panBuf[:0]
			panBuf, err = pan.Unpack(panBuf, &packed)
			clear(packed[:])
			if err != nil {
				queryRows.Close()
				return rows, batches, fmt.Errorf("rotatesvc: token_id %d: %w", tokenID, err)
			}

			// The whole point of the pass: the v2 index value, computed from
			// the PAN under k2.
			k := k2.Sum(panBuf)
			pan.Zero(panBuf)

			batch = append(batch, v2Row{tokenID, tok, k, batchID, createdAt})
			lastID = tokenID
		}
		queryRows.Close()
		if rerr := queryRows.Err(); rerr != nil {
			return rows, batches, fmt.Errorf("rotatesvc: reading range: %w", rerr)
		}
		if len(batch) == 0 {
			return rows, batches, nil
		}

		ids := make([]int64, len(batch))
		hmacs := make([][]byte, len(batch))
		toks := make([][]byte, len(batch))
		batchIDs := make([]int64, len(batch))
		times := make([]time.Time, len(batch))
		for i, b := range batch {
			key, tk := b.key, b.tok
			ids[i] = b.tokenID
			hmacs[i] = key[:]
			toks[i] = tk[:]
			batchIDs[i] = b.batchID
			times[i] = b.createdAt
		}

		// token_id is preserved exactly. The verification gate compares
		// sum(token_id) between generations, and dual-write must be able to
		// write the same id into both — so the v2 identity column is
		// overridden rather than generated.
		insert := fmt.Sprintf(`
			INSERT INTO %s (token_id, pan_hmac, token, batch_id, created_at)
			OVERRIDING SYSTEM VALUE
			SELECT * FROM unnest($1::bigint[], $2::bytea[], $3::bytea[], $4::bigint[], $5::timestamptz[])`,
			r.cfg.V2Table)

		if _, ierr := r.pool.Exec(ctx, insert, ids, hmacs, toks, batchIDs, times); ierr != nil {
			if isUniqueViolation(ierr) {
				// Hard stop. Two PANs colliding under k2, or a bug producing
				// duplicates: either way the v2 generation would map two cards
				// to one token.
				return rows, batches, fmt.Errorf("%w: %v", ErrUniqueViolation, ierr)
			}
			return rows, batches, fmt.Errorf("rotatesvc: loading v2 batch: %w", ierr)
		}

		if shards != nil {
			for _, b := range batch {
				shards.add(b.key, b.tok)
			}
		}

		rows += int64(len(batch))
		batches++
		cursor = lastID + 1
		if cursor >= hi {
			return rows, batches, nil
		}
	}
}

// tokenIDBounds splits [1, watermark] into n contiguous ranges.
func tokenIDBounds(watermark int64, n int) []int64 {
	if n < 1 {
		n = 1
	}
	if watermark < int64(n) {
		return []int64{1, watermark + 1}
	}
	bounds := make([]int64, 0, n+1)
	step := watermark / int64(n)
	for i := 0; i < n; i++ {
		bounds = append(bounds, 1+int64(i)*step)
	}
	bounds = append(bounds, watermark+1)
	return bounds
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}
	return false
}

var _ = pgx.ErrNoRows
var _ = shard.RecordLen
