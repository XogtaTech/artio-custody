// Package batch implements the file tokenization path — the dominant path in
// section 5 of the design.
//
//	read batch → HMAC → sort by pan_hmac, dedupe → merge scan shards →
//	insert misses parallel per partition → replication confirmed → emit
//
// Two properties are load-bearing and everything here is shaped around them.
//
// # Emit only after replication is confirmed
//
// Section 9's ordering rule. A token released before its mapping is durable on
// both sides is a token that can outlive its own record: if the primary dies
// before the WAL reaches DR, that card can never be detokenized, and no backfill
// can recover it because the mapping never existed anywhere else. So nothing is
// written to the output until every insert has committed under synchronous
// replication.
//
// # No PAN ever receives two tokens
//
// Two hazards, per section 5. Intra-batch: the same new PAN appearing many
// times in one file, handled by deduplicating on pan_hmac before assignment —
// which falls out of the sort already being done for index locality. And
// concurrency: two workers racing on the same new PAN, handled by
// ON CONFLICT DO NOTHING plus a re-select, in pgstore.
package batch

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"sync"
	"time"

	"github.com/xogtatech/artio-custody/core/fault"
	"github.com/xogtatech/artio-custody/core/hmacwire"
	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/pan"
	"github.com/xogtatech/artio-custody/core/shard"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/tokenizesvc/pgstore"
	"github.com/xogtatech/artio-ingest/artio-obs/metrics"
)

// HMACClient computes pan_hmac. Satisfied by hmacwire.Client and, for
// concurrent hashing, hmacwire.Pool.
//
// An interface rather than the concrete client because this process must not
// hold k_index — the whole point of section 4's split. Depending on the
// contract rather than the implementation keeps that visible.
type HMACClient interface {
	SumBatch(dst []index.Key, pans [][]byte) error

	// SumBatchVersions hashes one batch under two k_index versions in a single
	// exchange, for rotation dual-write. dstB and keyB are nil and zero
	// outside a rotation.
	SumBatchVersions(dstA, dstB []index.Key, pans [][]byte, keyA, keyB uint16) error
}

// VaultEntry is one PAN to be sealed under the vault's DEK.
type VaultEntry struct {
	Token token.Token
	PAN   []byte
}

// VaultWriter is the narrow store(token, PAN) call from section 4.
//
// The tokenize service holds no DEK. When Vault performed the crypto it could
// grant encrypt-without-decrypt, and this service could write pan_ct while
// being structurally unable to read it. Holding raw key material removes that
// option, so the separation falls back to a process boundary — this interface
// is that boundary.
type VaultWriter interface {
	// Store must be durable before the caller records the token in pan_index.
	// A pan_index row with no vault counterpart is an orphan: a token in a
	// caller's hands that can never be detokenized. The reverse — a vault row
	// with no index entry — is merely a wasted token.
	Store(ctx context.Context, entries []VaultEntry) error
}

// Config parameterises a Tokenizer.
type Config struct {
	// Partitions must match the schema and the shard store.
	Partitions int

	// Workers bounds concurrency across every parallel stage. Section 15
	// requires this to be configuration and never a constant: 14 threads
	// locally and 128 on UCS must be a config change, not a refactor.
	Workers int

	// HMACBatchSize chunks the IPC to the HMAC service.
	HMACBatchSize int

	// DualWriteTable and DualWriteKeyVersion enable rotation step A2: every
	// new assignment is recorded in both generations, under both k_index
	// versions, with the same token_id.
	//
	// Both empty outside a rotation, which is the steady state. Setting only
	// one is a configuration error and New refuses it — a table with no key
	// would be written with the wrong index values, which is worse than not
	// writing it at all.
	DualWriteTable      string
	DualWriteKeyVersion uint16

	// RequireLuhn rejects rows whose check digit does not validate. Off by
	// default: a rejected row is an operational incident either way, and
	// whether a malformed stored PAN should fail a 10M-row batch is a policy
	// call rather than a library one.
	RequireLuhn bool

	Logger *slog.Logger

	// Metrics receives the outcome counter; nil means metrics.Default.
	Metrics *metrics.Registry
}

func (c *Config) setDefaults() error {
	if c.Partitions < 1 {
		return fmt.Errorf("batch: partitions must be at least 1, got %d", c.Partitions)
	}
	if c.Workers <= 0 {
		c.Workers = runtime.GOMAXPROCS(0)
	}
	if c.HMACBatchSize <= 0 || c.HMACBatchSize > hmacwire.MaxBatch {
		c.HMACBatchSize = hmacwire.MaxBatch
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return nil
}

// Tokenizer runs the file path.
type Tokenizer struct {
	cfg    Config
	hmac   HMACClient
	store  *pgstore.Store
	shards *shard.Store
	vault  VaultWriter
	log    *slog.Logger

	// What each unique PAN in a batch turned out to be. Until now this split
	// existed only in the per-batch log line, which makes the one question a
	// load test asks — how many of these were genuinely new — answerable only
	// by parsing logs after the fact. The zero Counter records nowhere, so a
	// Tokenizer built without a registry is unaffected.
	hot, db, assigned metrics.Counter
}

// New builds a Tokenizer.
func New(cfg Config, hmac HMACClient, store *pgstore.Store, shards *shard.Store, vault VaultWriter) (*Tokenizer, error) {
	if err := cfg.setDefaults(); err != nil {
		return nil, err
	}
	if hmac == nil || store == nil || shards == nil || vault == nil {
		return nil, errors.New("batch: hmac client, store, shards and vault are all required")
	}
	if shards.Partitions() != cfg.Partitions {
		return nil, fmt.Errorf("batch: configured for %d partitions but the shard store has %d",
			cfg.Partitions, shards.Partitions())
	}
	if (cfg.DualWriteTable == "") != (cfg.DualWriteKeyVersion == 0) {
		return nil, errors.New("batch: dual-write needs both a table and a k_index version; " +
			"writing one generation with the other's index values is worse than not writing it")
	}
	t := &Tokenizer{cfg: cfg, hmac: hmac, store: store, shards: shards, vault: vault, log: cfg.Logger}
	reg := cfg.Metrics
	if reg == nil {
		reg = metrics.Default
	}
	outcome := reg.NewCounter("tokenize_pan_outcome_total",
		"Unique PANs by what resolving them required.", "outcome")
	t.hot = outcome.With("resolved_from_shards")
	t.db = outcome.With("resolved_from_db")
	t.assigned = outcome.With("assigned")
	return t, nil
}

// Stats describes what a batch did.
type Stats struct {
	Rows        int
	UniquePANs  int
	ResolvedHot int // found in shards or delta
	ResolvedDB  int // found in Postgres despite missing from the lookup structure
	Assigned    int // genuinely new
	Duration    time.Duration
}

// Result carries the tokens for a batch, in the caller's row order.
type Result struct {
	Tokens []token.Token
	Stats  Stats
}

// Tokenize resolves a batch of PANs to tokens.
//
// pans is in file order and the returned tokens are parallel to it. The caller
// retains ownership of the PAN slices; this function does not zero them,
// because the caller's reader usually owns the backing buffer. It does zero
// every copy it makes.
func (t *Tokenizer) Tokenize(ctx context.Context, batchID int64, pans [][]byte) (*Result, error) {
	start := time.Now()
	stats := Stats{Rows: len(pans)}
	if len(pans) == 0 {
		return &Result{Stats: stats}, nil
	}

	// The replication gate is not here. It protects assignment, and a batch
	// whose every PAN is already known assigns nothing — so it runs in
	// assign(), once, and only when there is a miss. Paying two Postgres round
	// trips up front was 85% of a small pure-resolve batch's cost.

	if err := t.validate(pans); err != nil {
		return nil, err
	}

	keys, dualKeys, err := t.hashAll(pans)
	if err != nil {
		return nil, err
	}

	// Dedupe and partition in one pass. Section 5: the same new PAN appearing
	// many times in one file must be assigned once and fanned back out.
	plan := t.plan(keys, dualKeys, pans)
	stats.UniquePANs = plan.unique

	resolved := make([]token.Token, plan.unique)
	found := make([]bool, plan.unique)

	// Stages 1 and 2 run inside the shard store's assignment guard, so a
	// compaction cannot freeze the delta while this batch is between reading
	// the lookup structure and publishing what it assigned. A compaction that
	// froze mid-batch could record a watermark above a token_id this batch has
	// committed but not yet merged, and that mapping would then be in neither
	// the new shards nor any rebuilt delta.
	assigned, dbHits, err := func() (int, int, error) {
		release := t.shards.AssignGuard()
		defer release()

		// Stage 1: merge scan, one worker per hash range. Each worker's slice
		// is already sorted and belongs to exactly one shard, so there is no
		// cross-worker state.
		if err := t.mergeScan(plan, resolved, found); err != nil {
			return 0, 0, err
		}
		for _, ok := range found {
			if ok {
				stats.ResolvedHot++
			}
		}

		// Stage 2: everything the lookup structure missed needs a decision
		// from Postgres, which is the authority.
		return t.assign(ctx, batchID, plan, resolved, found)
	}()
	if err != nil {
		return nil, err
	}
	stats.Assigned = assigned
	stats.ResolvedDB = dbHits

	// The last instant at which nothing has been released. Section 9's whole
	// ordering rule is that dying here must cost a retry and nothing else.
	if err := fault.Point(fault.BeforeEmit); err != nil {
		return nil, err
	}

	// Stage 3: fan the deduplicated tokens back out to every row.
	out := make([]token.Token, len(pans))
	for slot, rows := range plan.rows {
		tok := resolved[slot]
		if tok.IsZero() {
			return nil, fmt.Errorf("batch: unique key %d resolved to no token", slot)
		}
		for _, row := range rows {
			out[row] = tok
		}
	}
	for i, tok := range out {
		if tok.IsZero() {
			return nil, fmt.Errorf("batch: row %d resolved to no token", i)
		}
	}

	stats.Duration = time.Since(start)
	t.hot.Add(float64(stats.ResolvedHot))
	t.db.Add(float64(stats.ResolvedDB))
	t.assigned.Add(float64(stats.Assigned))
	t.log.Info("batch tokenized",
		"batch_id", batchID,
		"rows", stats.Rows,
		"unique", stats.UniquePANs,
		"resolved_from_shards", stats.ResolvedHot,
		"resolved_from_db", stats.ResolvedDB,
		"assigned", stats.Assigned,
		"duration", stats.Duration)

	return &Result{Tokens: out, Stats: stats}, nil
}

func (t *Tokenizer) validate(pans [][]byte) error {
	check := pan.ValidateFormat
	if t.cfg.RequireLuhn {
		check = pan.Validate
	}
	for i, p := range pans {
		if err := check(p); err != nil {
			// The PAN itself is never in the error. A rejected row is
			// identified by position, which is what an operator needs to find
			// it in the source file anyway.
			return fmt.Errorf("batch: row %d: %w", i, err)
		}
	}
	return nil
}

// hashAll sends the batch through the HMAC service in chunks, concurrently.
//
// The chunks go out in parallel, bounded by Workers: with an hmacwire.Pool
// behind the interface each chunk gets its own connection, so a large batch
// is no longer one exchange after another on a single socket. Each chunk
// writes only its own sub-slice of keys, which is what keeps keys[i] the hash
// of pans[i] regardless of completion order.
//
// During a rotation both index values come back from one exchange. Asking twice
// would double the IPC and put the same plaintext PAN on the wire again, which
// is the opposite of what section 4's isolation is for.
func (t *Tokenizer) hashAll(pans [][]byte) (keys, dualKeys []index.Key, err error) {
	keys = make([]index.Key, len(pans))
	if t.cfg.DualWriteKeyVersion != 0 {
		dualKeys = make([]index.Key, len(pans))
	}

	chunk := func(off int) error {
		end := min(off+t.cfg.HMACBatchSize, len(pans))
		var dstB []index.Key
		if dualKeys != nil {
			dstB = dualKeys[off:end]
		}
		if err := t.hmac.SumBatchVersions(keys[off:end], dstB, pans[off:end],
			0, t.cfg.DualWriteKeyVersion); err != nil {
			return fmt.Errorf("batch: hashing rows %d..%d: %w", off, end, err)
		}
		return nil
	}

	// The common case — a micro-batch or a request under one chunk — pays no
	// goroutine.
	if len(pans) <= t.cfg.HMACBatchSize || t.cfg.Workers <= 1 {
		for off := 0; off < len(pans); off += t.cfg.HMACBatchSize {
			if err := chunk(off); err != nil {
				return nil, nil, err
			}
		}
		return keys, dualKeys, nil
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
		sem      = make(chan struct{}, t.cfg.Workers)
	)
	for off := 0; off < len(pans); off += t.cfg.HMACBatchSize {
		sem <- struct{}{}
		mu.Lock()
		failed := firstErr != nil
		mu.Unlock()
		if failed {
			<-sem
			break
		}
		wg.Add(1)
		go func(off int) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := chunk(off); err != nil {
				mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				mu.Unlock()
			}
		}(off)
	}
	wg.Wait()
	if firstErr != nil {
		return nil, nil, firstErr
	}
	return keys, dualKeys, nil
}

// plan is the deduplicated, partitioned, sorted view of a batch.
type plan struct {
	unique int

	// keys[slot] is the pan_hmac of unique entry slot.
	keys []index.Key

	// rows[slot] lists every input row carrying that key, so one assignment
	// fans out to all of them.
	rows [][]int32

	// buckets[p] holds the slots in partition p, sorted by key. Sorted
	// buckets are what the merge scan and the B-tree insert locality both
	// need, and section 11's partition-then-sort gets both from one pass with
	// no merge step.
	buckets [][]int32

	// pans aliases the caller's rows. Only the vault call needs a PAN, and
	// only for keys that turn out to be new, so nothing is copied until then.
	pans [][]byte

	// dualKeys[slot] is the same mapping's index value under the rotation's
	// new k_index version. Nil outside a rotation.
	dualKeys []index.Key
}

// panFor returns any input PAN carrying this unique key. They are all equal by
// construction — that is what having one slot means.
func (p plan) panFor(slot int32) []byte {
	rows := p.rows[slot]
	if len(rows) == 0 {
		return nil
	}
	return p.pans[rows[0]]
}

func (t *Tokenizer) plan(keys, dualKeys []index.Key, pans [][]byte) plan {
	p := plan{
		buckets: make([][]int32, t.cfg.Partitions),
		pans:    pans,
	}

	slotOf := make(map[index.Key]int32, len(keys))
	for row, k := range keys {
		slot, seen := slotOf[k]
		if !seen {
			slot = int32(len(p.keys)) // #nosec G115 -- slot numbers the unique keys of this batch, so it is below len(pans); the API caps a batch body at 64 MiB, far under 2^31 PANs
			slotOf[k] = slot
			p.keys = append(p.keys, k)
			p.rows = append(p.rows, nil)
			if dualKeys != nil {
				p.dualKeys = append(p.dualKeys, dualKeys[row])
			}
			part := k.Partition(t.cfg.Partitions)
			p.buckets[part] = append(p.buckets[part], slot)
		}
		p.rows[slot] = append(p.rows[slot], int32(row))
	}
	p.unique = len(p.keys)

	for part := range p.buckets {
		b := p.buckets[part]
		sortSlotsByKey(b, p.keys)
	}
	return p
}

// mergeScan resolves each partition's sorted slice against its own shard.
func (t *Tokenizer) mergeScan(p plan, resolved []token.Token, found []bool) error {
	return t.parallelPartitions(func(part int) error {
		slots := p.buckets[part]
		if len(slots) == 0 {
			return nil
		}

		keys := make([]index.Key, len(slots))
		for i, slot := range slots {
			keys[i] = p.keys[slot]
		}

		return t.shards.MergeScanPartition(part, keys, func(i int, tok token.Token) {
			slot := slots[i]
			resolved[slot] = tok
			found[slot] = true
		})
	})
}

// assign resolves everything the shards missed.
//
// It runs in three steps, and the order between them is section 9's rule:
//
//  1. Collect every miss across all partitions, and stop here if there are
//     none. A pure-resolve batch never reaches Postgres, not even for the
//     replication gate.
//  2. Confirm synchronous replication, once for the batch, then generate a
//     token per miss and seal all of them into the vault in ONE Store call.
//     The vault table is range-partitioned by random token, so every Put
//     touches every vault partition whatever its size; one Put per pan_hmac
//     partition multiplied that by 64 and is the likeliest source of the
//     LockManager wait that capped minting. See docs/deviations.md.
//  3. Insert into pan_index in parallel per pan_hmac partition, as before,
//     using the tokens generated in step 2.
//
// The vault write is durable before any index insert starts, so a failure
// between them — or partway through step 3 — wastes tokens and never orphans
// one: a vault row with no index entry is unreachable, an index entry with no
// vault row is a token that can never be detokenized.
//
// Section 11 addresses the apparent conflict with "one commit per batch": a
// single Postgres transaction is bound to one backend, so parallel inserts mean
// multiple transactions. That does not break anything, because assignment is
// idempotent per PAN. If some partitions commit and the job dies, the committed
// mappings are durable and correct, nothing was emitted, and a retry finds the
// same tokens through ON CONFLICT plus re-select. A partial batch is resumable,
// not corrupt — which is why there is no PREPARE TRANSACTION here.
func (t *Tokenizer) assign(ctx context.Context, batchID int64, p plan, resolved []token.Token, found []bool) (assigned, dbHits int, err error) {
	// Step 1: the misses, per partition, plus one flat list in the same order
	// for the vault. partStart[part] is where that partition's misses begin in
	// the flat list, so its tokens are tokens[partStart[part]:][:len(misses)].
	missesByPart := make([][]int32, t.cfg.Partitions)
	partStart := make([]int, t.cfg.Partitions)
	var allMisses []int32
	for part, slots := range p.buckets {
		partStart[part] = len(allMisses)
		for _, slot := range slots {
			if !found[slot] {
				missesByPart[part] = append(missesByPart[part], slot)
				allMisses = append(allMisses, slot)
			}
		}
	}
	if len(allMisses) == 0 {
		return 0, 0, nil
	}

	// Step 2. The gate first: if the standby has dropped, no token may be
	// assigned — failing here costs a retry, whereas assigning costs a token
	// that may not survive a failover. Nothing has been written yet.
	if err := t.store.RequireSynchronousReplication(ctx); err != nil {
		return 0, 0, err
	}

	// A token per miss. Distinctness within the batch is enforced by
	// GenerateBatch; UNIQUE on the vault's primary key remains the backstop.
	tokens := make([]token.Token, len(allMisses))
	if err := token.GenerateBatch(tokens); err != nil {
		return 0, 0, err
	}

	// The vault first, for the whole request. vaultclient splits it under the
	// service's body cap, so one call here may still be several requests; it
	// returns only once all of them are durable.
	if err := t.storeInVault(ctx, allMisses, tokens, p); err != nil {
		return 0, 0, err
	}

	// The window in which vault rows exist and their index entries do not.
	// Dying here must waste tokens, never orphan one.
	if err := fault.Point(fault.AfterVaultStore); err != nil {
		return 0, 0, err
	}

	// Step 3: the index inserts, per partition.
	var (
		mu       sync.Mutex
		totalNew int
		totalDB  int
	)
	builders := make([]*shard.Builder, t.cfg.Partitions)

	err = t.parallelPartitions(func(part int) error {
		misses := missesByPart[part]
		if len(misses) == 0 {
			return nil
		}
		partTokens := tokens[partStart[part] : partStart[part]+len(misses)]

		assignments := make([]pgstore.Assignment, len(misses))
		for i, slot := range misses {
			assignments[i] = pgstore.Assignment{Key: p.keys[slot], Token: partTokens[i]}
		}

		// Partway through the parallel per-partition inserts, so that some
		// partitions commit and others do not.
		if err := fault.Point(fault.MidPartitions); err != nil {
			return err
		}

		results, err := t.store.Assign(ctx, batchID, assignments)
		if err != nil {
			return err
		}

		byKey := make(map[index.Key]pgstore.Result, len(results))
		for _, r := range results {
			byKey[r.Key] = r
		}

		builder := shard.NewBuilder(len(misses))
		var secondary []pgstore.SecondaryRow
		if p.dualKeys != nil {
			secondary = make([]pgstore.SecondaryRow, 0, len(misses))
		}
		newHere, dbHere := 0, 0
		for _, slot := range misses {
			r, ok := byKey[p.keys[slot]]
			if !ok {
				return fmt.Errorf("batch: partition %d: key %v missing from the assignment result",
					part, p.keys[slot])
			}
			// r.Token is authoritative. When this worker lost a race it is the
			// winner's token, not the one proposed above — and the proposed
			// one, already in the vault, is a wasted token.
			resolved[slot] = r.Token
			found[slot] = true
			builder.Add(r.TokenID, r.Key, r.Token)
			if p.dualKeys != nil {
				secondary = append(secondary, pgstore.SecondaryRow{
					TokenID: r.TokenID,
					Key:     p.dualKeys[slot],
					Token:   r.Token,
				})
			}
			if r.Assigned {
				newHere++
			} else {
				dbHere++
			}
		}

		// The generation being built, with the same token_id. This runs after
		// the primary insert because it needs the ids that insert produced, and
		// because a mapping that exists only in v2 would be invisible to the
		// live system.
		if len(secondary) > 0 {
			if err := t.store.WriteSecondary(ctx, t.cfg.DualWriteTable, batchID, secondary); err != nil {
				return err
			}
		}

		mu.Lock()
		builders[part] = builder
		totalNew += newHere
		totalDB += dbHere
		mu.Unlock()
		return nil
	})
	if err != nil {
		return 0, 0, err
	}

	// The mappings are durable but this process has not indexed them yet.
	if err := fault.Point(fault.AfterAssign); err != nil {
		return 0, 0, err
	}

	// Every insert has committed. Under synchronous replication that means the
	// standby has confirmed, which is the ordering rule satisfied — so the
	// delta may now be published and, after that, the caller may emit.
	//
	// Merging before the commits confirmed would publish mappings that are not
	// yet durable.
	if err := t.shards.Delta().Merge(builders...); err != nil {
		return 0, 0, fmt.Errorf("batch: publishing delta: %w", err)
	}
	return totalNew, totalDB, nil
}

// storeInVault hands the new PANs to the vault service, all in one call.
//
// The PANs are re-derived from the plan rather than carried through the
// pipeline, so the only copies live for the duration of this call and are
// zeroed on the way out.
func (t *Tokenizer) storeInVault(ctx context.Context, misses []int32, tokens []token.Token, p plan) error {
	entries := make([]VaultEntry, len(misses))
	defer func() {
		for i := range entries {
			pan.Zero(entries[i].PAN)
		}
	}()

	for i, slot := range misses {
		src := p.panFor(slot)
		if src == nil {
			return fmt.Errorf("batch: no PAN retained for unique key %d", slot)
		}
		entries[i] = VaultEntry{Token: tokens[i], PAN: append([]byte(nil), src...)}
	}
	if err := t.vault.Store(ctx, entries); err != nil {
		return fmt.Errorf("batch: storing %d PANs in the vault: %w", len(entries), err)
	}
	return nil
}

// parallelPartitions runs fn once per partition across a bounded worker pool.
func (t *Tokenizer) parallelPartitions(fn func(part int) error) error {
	workers := min(t.cfg.Workers, t.cfg.Partitions)
	parts := make(chan int, t.cfg.Partitions)
	for p := 0; p < t.cfg.Partitions; p++ {
		parts <- p
	}
	close(parts)

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		firstErr error
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for part := range parts {
				mu.Lock()
				stop := firstErr != nil
				mu.Unlock()
				if stop {
					return
				}
				if err := fn(part); err != nil {
					mu.Lock()
					if firstErr == nil {
						firstErr = err
					}
					mu.Unlock()
					return
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}
