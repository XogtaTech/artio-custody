package rotatesvc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/pan"
	"github.com/xogtatech/artio-custody/core/token"
)

// Phase B — the maintenance window, from section 10.1.
//
// The build does not fit in the window and does not need to. The window is
// spent on quiesce, verification, swap and smoke test, with rollback margin
// left over — 42 minutes committed against 60, with 18 in reserve.
//
// Everything here is written so that the abort criteria are checkable in code
// rather than by eye:
//
//	Count or checksum mismatch between generations   abort before swap
//	Sampled round-trip mismatch                      abort before swap
//	Unique violation during build                    abort in Phase A
//	DR replication lag above threshold at window open postpone the window
//	Rename cannot acquire lock after 5 min of retries roll back, abort
//	Smoke test failure                               flip pointer back, rename back

// ErrVerificationFailed means the two generations disagree. Never swap on it.
var ErrVerificationFailed = errors.New("rotatesvc: verification gate failed")

// Checksum is the cheap aggregate section 10.1 compares between generations.
type Checksum struct {
	Table    string
	Count    int64
	SumID    int64
	MinID    int64
	MaxID    int64
	Distinct int64
	// Hash is over every row's token_id and token, in no order.
	Hash int64
}

func (c Checksum) String() string {
	return fmt.Sprintf("%s: count=%d sum=%d min=%d max=%d distinct_tokens=%d",
		c.Table, c.Count, c.SumID, c.MinID, c.MaxID, c.Distinct)
}

// Checksum computes the aggregate for one generation, of its rows up to a token_id.
func (r *Rotator) Checksum(ctx context.Context, table string, upTo int64) (Checksum, error) {
	c := Checksum{Table: table}
	sql := fmt.Sprintf(`
		SELECT count(*), coalesce(sum(token_id),0), coalesce(min(token_id),0),
		       coalesce(max(token_id),0), count(DISTINCT token), `+rowsHash+`
		FROM %s WHERE token_id <= $1`, table)
	if err := r.pool.QueryRow(ctx, sql, upTo).
		Scan(&c.Count, &c.SumID, &c.MinID, &c.MaxID, &c.Distinct, &c.Hash); err != nil {
		return c, fmt.Errorf("rotatesvc: checksumming %s: %w", table, err)
	}
	return c, nil
}

const rowsHash = `coalesce(bit_xor(hashtextextended(token_id || ':' || encode(token, 'hex'), 0)), 0)`

// written is the highest token_id of the live index below which no row can still
// come. An insert has the table's lock from before it takes its id until it commits,
// so once this has that lock, for a moment, every id there is has its row or never will.
//
// Like a swap it waits for that lock only a moment at a time, because new cards wait
// behind it.
func (r *Rotator) written(ctx context.Context) (id int64, err error) {
	for deadline := time.Now().Add(r.cfg.RetryFor); ; {
		if id, err = r.tryWritten(ctx); !isLockTimeout(err) {
			return id, err
		}
		pause := pauseAfter(r.cfg.LockTimeout)
		if time.Now().Add(pause).After(deadline) {
			return 0, fmt.Errorf("rotatesvc: %s was never without a write under way for %v; the oldest is %s. End it, and verify again: %w",
				r.cfg.V1Table, r.cfg.RetryFor, r.oldestWriter(ctx), err)
		}
		r.log.Warn("waiting for writes to end", "table", r.cfg.V1Table, "oldest", r.oldestWriter(ctx), "again_in", pause)
		select {
		case <-time.After(pause):
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

// pauseAfter is how long to leave writes alone after waiting that long for a lock.
func pauseAfter(lockTimeout time.Duration) time.Duration { return 4 * lockTimeout }

func isLockTimeout(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "55P03"
}

// oldestWriter names the session that has written to the live index and not ended its
// transaction the longest. It is for a message, so it says as much when it cannot tell.
func (r *Rotator) oldestWriter(ctx context.Context) string {
	var s string
	if err := r.pool.QueryRow(ctx, `SELECT format('process %s of %s (%s, %s), since %s', a.pid, a.usename, a.application_name, a.state, a.xact_start::timestamptz(0))
		FROM pg_locks l JOIN pg_stat_activity a USING (pid)
		WHERE l.relation = to_regclass($1) AND l.granted AND l.mode = 'RowExclusiveLock' AND a.pid <> pg_backend_pid()
		ORDER BY a.xact_start LIMIT 1`, r.cfg.V1Table).Scan(&s); err != nil {
		return "not known"
	}
	return s
}

func (r *Rotator) tryWritten(ctx context.Context) (id int64, err error) {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL lock_timeout = '%dms'", r.cfg.LockTimeout.Milliseconds())); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf("LOCK TABLE %s IN SHARE ROW EXCLUSIVE MODE", r.cfg.V1Table)); err != nil {
		return 0, fmt.Errorf("rotatesvc: %s: %w", r.cfg.V1Table, err)
	}
	if err := tx.QueryRow(ctx, fmt.Sprintf("SELECT coalesce(max(token_id), 0) FROM %s", r.cfg.V1Table)).Scan(&id); err != nil {
		return 0, fmt.Errorf("rotatesvc: %s: %w", r.cfg.V1Table, err)
	}
	return id, nil
}

// VerifyReport is the outcome of the gate.
type VerifyReport struct {
	V1       Checksum
	V2       Checksum
	Sampled  int
	Mismatch []string
	Duration time.Duration
	Verified bool
}

// Verify is the gate at step B3.
//
// Section 10.1: "The failure mode here is silent, so this is not optional."
// Two checks, because they catch different things:
//
//   - The aggregate catches a dropped partition, a truncated load, a batch
//     that never ran. Cheap enough to run over the whole table.
//   - The sampled round-trip catches truncation and a silently skipped batch —
//     anything where the counts line up but the values do not. Drawing PANs
//     from the vault and confirming each resolves to the same token through
//     both generations is the only check that tests the actual mapping.
//
// sampleSize of zero skips the round-trip, which is a mistake outside tests.
//
// It compares the rows there are when it begins. Those that come after are compared
// by Swap, with writes stopped.
func (r *Rotator) Verify(ctx context.Context, sampleSize int) (VerifyReport, error) {
	start := time.Now()
	var rep VerifyReport

	upTo, err := r.written(ctx)
	if err != nil {
		return rep, err
	}
	v1, err := r.Checksum(ctx, r.cfg.V1Table, upTo)
	if err != nil {
		return rep, err
	}
	v2, err := r.Checksum(ctx, r.cfg.V2Table, upTo)
	if err != nil {
		return rep, err
	}
	rep.V1, rep.V2 = v1, v2

	if v1.Count != v2.Count {
		rep.Mismatch = append(rep.Mismatch,
			fmt.Sprintf("row count: v1 has %d, v2 has %d", v1.Count, v2.Count))
	}
	if v1.SumID != v2.SumID {
		// token_id must be preserved exactly. A mismatch means rows were
		// renumbered, which breaks the delta watermark after the swap.
		rep.Mismatch = append(rep.Mismatch,
			fmt.Sprintf("sum(token_id): v1 has %d, v2 has %d", v1.SumID, v2.SumID))
	}
	if v1.MinID != v2.MinID || v1.MaxID != v2.MaxID {
		rep.Mismatch = append(rep.Mismatch,
			fmt.Sprintf("token_id range: v1 is [%d,%d], v2 is [%d,%d]",
				v1.MinID, v1.MaxID, v2.MinID, v2.MaxID))
	}
	if v1.Distinct != v2.Distinct {
		rep.Mismatch = append(rep.Mismatch,
			fmt.Sprintf("distinct tokens: v1 has %d, v2 has %d", v1.Distinct, v2.Distinct))
	}
	if v1.Hash != v2.Hash {
		rep.Mismatch = append(rep.Mismatch, "a token_id has one token in v1 and another in v2")
	}

	if sampleSize > 0 {
		n, mismatches, err := r.sampledRoundTrip(ctx, sampleSize)
		if err != nil {
			return rep, err
		}
		rep.Sampled = n
		rep.Mismatch = append(rep.Mismatch, mismatches...)
	}

	rep.Duration = time.Since(start)
	rep.Verified = len(rep.Mismatch) == 0

	if !rep.Verified {
		r.log.Error("verification gate FAILED — do not swap",
			"v1", v1.String(), "v2", v2.String(), "mismatches", rep.Mismatch)
		return rep, fmt.Errorf("%w: %v", ErrVerificationFailed, rep.Mismatch)
	}

	r.verified = upTo
	r.log.Info("verification gate passed",
		"rows", v1.Count, "sampled_round_trips", rep.Sampled, "duration", rep.Duration)
	return rep, nil
}

// sampledRoundTrip draws random PANs from the vault and confirms each resolves
// to the same token through both generations.
//
// This is the check that actually tests the mapping. The aggregate above would
// pass happily if every v2 value were wrong but the counts matched.
func (r *Rotator) sampledRoundTrip(ctx context.Context, n int) (checked int, mismatches []string, err error) {
	sql := fmt.Sprintf(`
		SELECT p.token_id, p.token, p.pan_hmac, v.pan_ct, v.dek_version
		FROM %s p JOIN %s v ON v.token = p.token
		ORDER BY random()
		LIMIT $1`, r.cfg.V1Table, r.cfg.VaultTable)

	rows, err := r.pool.Query(ctx, sql, n)
	if err != nil {
		return 0, nil, fmt.Errorf("rotatesvc: sampling: %w", err)
	}
	defer rows.Close()

	type sample struct {
		tokenID int64
		tok     token.Token
		v1Key   index.Key
		v2Key   index.Key
	}
	var samples []sample

	var packed [pan.PackedLen]byte
	defer clear(packed[:])
	panBuf := make([]byte, 0, pan.MaxLen)
	defer pan.Zero(panBuf[:cap(panBuf)])

	for rows.Next() {
		var (
			tokenID int64
			rawTok  []byte
			rawKey  []byte
			ct      []byte
			dekVer  int32
		)
		if err := rows.Scan(&tokenID, &rawTok, &rawKey, &ct, &dekVer); err != nil {
			return 0, nil, fmt.Errorf("rotatesvc: scanning sample: %w", err)
		}

		var s sample
		s.tokenID = tokenID
		copy(s.tok[:], rawTok)
		copy(s.v1Key[:], rawKey)

		aead, err := r.dek.aead(int(dekVer))
		if err != nil {
			return 0, nil, err
		}
		nonce := s.tok.Nonce()
		pt, err := aead.Open(nil, nonce[:], ct, nil)
		if err != nil {
			return 0, nil, fmt.Errorf("rotatesvc: sample token_id %d failed to decrypt: %w",
				tokenID, err)
		}
		copy(packed[:], pt)
		clear(pt)

		panBuf = panBuf[:0]
		panBuf, err = pan.Unpack(panBuf, &packed)
		clear(packed[:])
		if err != nil {
			return 0, nil, err
		}
		s.v2Key = r.k2.Sum(panBuf)
		pan.Zero(panBuf)

		samples = append(samples, s)
	}
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}

	// Now confirm each sampled PAN reaches the same token through v2.
	for _, s := range samples {
		var gotToken []byte
		var gotID int64
		key := s.v2Key
		sql := fmt.Sprintf(`SELECT token_id, token FROM %s WHERE pan_hmac = $1`, r.cfg.V2Table)
		if err := r.pool.QueryRow(ctx, sql, key[:]).Scan(&gotID, &gotToken); err != nil {
			mismatches = append(mismatches, fmt.Sprintf(
				"token_id %d: its PAN does not resolve in v2 (%v)", s.tokenID, err))
			continue
		}

		var got token.Token
		copy(got[:], gotToken)
		if got != s.tok {
			mismatches = append(mismatches, fmt.Sprintf(
				"token_id %d: v1 gives token %v, v2 gives %v — the same card would "+
					"get two tokens", s.tokenID, s.tok, got))
		}
		if gotID != s.tokenID {
			mismatches = append(mismatches, fmt.Sprintf(
				"token_id %d resolved to token_id %d in v2", s.tokenID, gotID))
		}
		checked++
	}
	return checked, mismatches, nil
}

// Tables is which there are beside the live one: a retired generation, and a next one.
func (r *Rotator) Tables(ctx context.Context) (retired, next bool, err error) {
	if err := r.pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL, to_regclass($2) IS NOT NULL`,
		r.cfg.V1Table+"_v1", r.cfg.V2Table).Scan(&retired, &next); err != nil {
		return false, false, fmt.Errorf("rotatesvc: reading which tables there are: %w", err)
	}
	return retired, next, nil
}

// Swapped is whether the live table is of the generation a rotation swaps to: there
// is no next one any more. The retired one may have been dropped since. Both there is
// a rotation begun while the one before is still kept, which has no name left to retire
// the live table to.
func (r *Rotator) Swapped(ctx context.Context) (bool, error) {
	retired, next, err := r.Tables(ctx)
	if err != nil {
		return false, err
	}
	if retired && next {
		return false, fmt.Errorf("rotatesvc: there are both %s_v1, which an earlier rotation retired, and %s; "+
			"finish the earlier one with drop-v1 first", r.cfg.V1Table, r.cfg.V2Table)
	}
	return !next, nil
}

// Swap renames the two generations, at step B4.
//
// Once nothing can write it compares the rows since the gate first. A card whose write
// to the first index went through and to the second did not has a token by now that the
// second one does not know, and would get another.
//
// Section 10.1: the rename is metadata-only and sub-second when it lands, but
// ACCESS EXCLUSIVE "queues ahead of new readers, so one long-running query
// stacks everything behind it — use the short lock_timeout and retry in a loop
// rather than waiting."
//
// So this retries with a short timeout rather than blocking. Waiting on the
// lock would stall every reader behind it for as long as the offending query
// runs, turning a two-second operation into an outage.
func (r *Rotator) Swap(ctx context.Context, lockTimeout, retryFor time.Duration) error {
	if lockTimeout <= 0 {
		lockTimeout = 2 * time.Second
	}
	if retryFor <= 0 {
		retryFor = 5 * time.Minute
	}

	retiredName := r.cfg.V1Table + "_v1"
	deadline := time.Now().Add(retryFor)
	attempt, differed := 0, 0

	for {
		attempt++
		err := r.trySwap(ctx, lockTimeout, retiredName)
		if err == nil {
			r.log.Info("swap complete",
				"attempts", attempt,
				"retired", retiredName,
				"live", r.cfg.V1Table)
			return nil
		}

		// A write under way has done its first half and waits for this one's lock to do
		// the second. It gets the chance; a row that stays alone is a refusal.
		if errors.Is(err, ErrVerificationFailed) {
			if differed++; differed > 5 {
				return fmt.Errorf("%w. Nothing has been swapped. A card can have got its token in the first index alone, "+
					"when its request was cut short. Run watermark, build with that, and verify, and then swap again", err)
			}
		}
		if time.Now().After(deadline) {
			// Section 10.1's abort criterion: "Rename cannot acquire lock
			// after 5 minutes of retries — roll back pointer flip, abort."
			return fmt.Errorf("rotatesvc: could not acquire the rename lock after %v "+
				"and %d attempts; roll the shard pointer back and abort: %w",
				retryFor, attempt, err)
		}

		// While an attempt waits for a long query, writes wait behind it. So most of the
		// time there is no attempt.
		pause := pauseAfter(lockTimeout)
		if errors.Is(err, ErrVerificationFailed) {
			pause = time.Second
		}
		r.log.Warn("swap attempt failed, retrying",
			"attempt", attempt, "error", err, "in", pause)
		select {
		case <-time.After(pause):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (r *Rotator) trySwap(ctx context.Context, lockTimeout time.Duration, retiredName string) error {
	if err := r.settled(ctx); err != nil {
		return err
	}
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx,
		fmt.Sprintf("SET LOCAL lock_timeout = '%dms'", lockTimeout.Milliseconds())); err != nil {
		return err
	}
	// The lock the renames need, before the comparison: an attempt that does not get it
	// has not held writes up for the time of a count.
	if _, err := tx.Exec(ctx, fmt.Sprintf("LOCK TABLE %s, %s IN ACCESS EXCLUSIVE MODE", r.cfg.V1Table, r.cfg.V2Table)); err != nil {
		return err
	}
	var rows, hash [2]int64
	for i, table := range []string{r.cfg.V1Table, r.cfg.V2Table} {
		if err := tx.QueryRow(ctx, fmt.Sprintf(`SELECT count(*), `+rowsHash+` FROM %s WHERE token_id > $1`, table), r.verified).
			Scan(&rows[i], &hash[i]); err != nil {
			return fmt.Errorf("rotatesvc: comparing the rows since the gate in %s: %w", table, err)
		}
	}
	if rows[0] != rows[1] || hash[0] != hash[1] {
		return fmt.Errorf("%w: of the rows after token_id %d, %s has %d and %s has %d, or they are not the same ones",
			ErrVerificationFailed, r.verified, r.cfg.V1Table, rows[0], r.cfg.V2Table, rows[1])
	}
	if _, err := tx.Exec(ctx,
		fmt.Sprintf("ALTER TABLE %s RENAME TO %s", r.cfg.V1Table, retiredName)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		fmt.Sprintf("ALTER TABLE %s RENAME TO %s", r.cfg.V2Table, r.cfg.V1Table)); err != nil {
		return err
	}

	// The v2 table was loaded with explicit token_ids, so its identity sequence
	// is still at 1. Left alone, the first assignment after the swap collides
	// with an existing row — and keeps colliding.
	//
	// This is the kind of detail that only shows up in production, so it is
	// part of the swap transaction rather than a follow-up step.
	if _, err := tx.Exec(ctx, fmt.Sprintf(
		`SELECT setval(pg_get_serial_sequence('%s', 'token_id'),
		                GREATEST((SELECT coalesce(max(token_id),0) FROM %s), 1))`,
		r.cfg.V1Table, r.cfg.V1Table)); err != nil {
		return fmt.Errorf("rotatesvc: advancing the v2 identity sequence: %w", err)
	}

	// The two hold the same rows, by the gate. What comes after this is in the new
	// one alone, and a rollback has to find it (sinceSwap).
	if _, err := tx.Exec(ctx, fmt.Sprintf(`DO $$ BEGIN EXECUTE format('COMMENT ON TABLE %s IS %%L',
		'%s' || (SELECT coalesce(max(token_id), 0) FROM %s)); END $$`, retiredName, swappedAt, r.cfg.V1Table)); err != nil {
		return fmt.Errorf("rotatesvc: marking the retired generation: %w", err)
	}

	return tx.Commit(ctx)
}

// swappedAt is how a swap marks the generation it retires: with the highest
// token_id both had then. Every row of the new one above it came after.
const swappedAt = "retired by a rotation at token_id "

// sinceSwap reads that mark; zero, every row, when an earlier release swapped.
func (r *Rotator) sinceSwap(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}) (int64, error) {
	var mark *string
	if err := q.QueryRow(ctx, `SELECT obj_description(to_regclass($1), 'pg_class')`, r.cfg.V1Table+"_v1").Scan(&mark); err != nil {
		return 0, fmt.Errorf("rotatesvc: reading when %s was retired: %w", r.cfg.V1Table+"_v1", err)
	}
	if mark == nil {
		return 0, nil
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(*mark, swappedAt), 10, 64)
	if err != nil {
		return 0, nil // someone else's comment
	}
	return id, nil
}

// missingFromRetired selects the rows of the live generation that the retired one
// has no token for.
const missingFromRetired = `FROM %[1]s p WHERE p.token_id > $1
	AND NOT EXISTS (SELECT 1 FROM %[1]s_v1 o WHERE o.token = p.token)`

// GivenSinceSwap counts the cards whose token only the new generation has.
func (r *Rotator) GivenSinceSwap(ctx context.Context) (n int64, err error) {
	since, err := r.sinceSwap(ctx, r.pool)
	if err != nil {
		return 0, err
	}
	if err := r.pool.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) `+missingFromRetired, r.cfg.V1Table), since).Scan(&n); err != nil {
		return 0, fmt.Errorf("rotatesvc: counting the cards first seen since the swap: %w", err)
	}
	return n, nil
}

// Rollback reverses a swap, for a failed smoke test or later.
//
// A card first seen since the swap has its token under the new key alone. Left
// behind, it would be new to the old index and get a second one, so its row goes
// back too, under k1, which may be nil when there is none. Refusing instead would
// take the way back away with the first new card.
//
// It is one transaction with the renames: the live table takes no writes from the
// moment its rows are read, and either every one of them is under the old key when
// that index is live again, or nothing has changed.
func (r *Rotator) Rollback(ctx context.Context, lockTimeout time.Duration, k1 *keys.Key) error {
	if lockTimeout <= 0 {
		lockTimeout = 2 * time.Second
	}
	retiredName := r.cfg.V1Table + "_v1"
	if err := r.settled(ctx); err != nil {
		return err
	}

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx,
		fmt.Sprintf("SET LOCAL lock_timeout = '%dms'", lockTimeout.Milliseconds())); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf("LOCK TABLE %s, %s IN SHARE ROW EXCLUSIVE MODE", r.cfg.V1Table, retiredName)); err != nil {
		return fmt.Errorf("rotatesvc: stopping writes to %s: %w", r.cfg.V1Table, err)
	}
	since, err := r.sinceSwap(ctx, tx)
	if err != nil {
		return err
	}
	// Above what either generation used, before any row is carried: the recorded delta
	// watermark, which they share, may not be ahead of one, or the service that reads
	// the rows after it would not know the card.
	if _, err := tx.Exec(ctx, fmt.Sprintf(`SELECT setval(pg_get_serial_sequence('%[2]s', 'token_id'),
		GREATEST((SELECT max(token_id) FROM %[1]s), (SELECT max(token_id) FROM %[2]s), 1))`, r.cfg.V1Table, retiredName)); err != nil {
		return fmt.Errorf("rotatesvc: advancing the retired index's sequence: %w", err)
	}
	carried, err := r.carryBack(ctx, tx, since, k1)
	if err != nil {
		return err
	}
	// The new generation goes back to what the gate compared. The rows carried back
	// have other ids in the old one, and a gate would refuse the two for ever; a
	// build makes them again, from the live rows.
	if carried > 0 {
		if _, err := tx.Exec(ctx, fmt.Sprintf(`DELETE FROM %s p WHERE p.token_id > $1
			AND NOT EXISTS (SELECT 1 FROM %s_v1 o WHERE o.token = p.token AND o.token_id = p.token_id)`, r.cfg.V1Table, r.cfg.V1Table), since); err != nil {
			return fmt.Errorf("rotatesvc: clearing the carried rows from the retired build: %w", err)
		}
	}
	if _, err := tx.Exec(ctx,
		fmt.Sprintf("ALTER TABLE %s RENAME TO %s", r.cfg.V1Table, r.cfg.V2Table)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		fmt.Sprintf("ALTER TABLE %s RENAME TO %s", retiredName, r.cfg.V1Table)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf("COMMENT ON TABLE %s IS NULL", r.cfg.V1Table)); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return err
	}
	r.log.Warn("swap rolled back; v1 is live again", "live", r.cfg.V1Table, "cards_carried_back", carried)
	return nil
}

// carryBack writes the rows of the live generation after since that the retired one
// lacks into it, under k1 and with ids of its own.
//
// Not with the ids they have. The new generation counted on from the rows both had,
// and the old one can hold one more: of a request that failed between its two
// writes, whose id the next card then got. The token of such a row was given to
// nobody. If its card was asked for again since, the token it got then replaces it.
func (r *Rotator) carryBack(ctx context.Context, tx pgx.Tx, since int64, k1 *keys.Key) (int64, error) {
	var h *index.Hasher
	if k1 != nil {
		var err error
		if h, err = index.NewHasher(k1); err != nil {
			return 0, fmt.Errorf("rotatesvc: k1: %w", err)
		}
	}
	var total int64
	first := map[index.Key]int64{}
	for cursor := since; ; {
		rows, err := tx.Query(ctx, fmt.Sprintf(`
			SELECT m.token_id, m.token, m.batch_id, m.created_at, v.pan_ct, v.dek_version
			  FROM (SELECT p.* `+missingFromRetired+` ORDER BY p.token_id LIMIT $2) m
			  LEFT JOIN %[2]s v ON v.token = m.token ORDER BY m.token_id`, r.cfg.V1Table, r.cfg.VaultTable), cursor, r.cfg.BatchSize)
		if err != nil {
			return total, fmt.Errorf("rotatesvc: reading the cards first seen since the swap: %w", err)
		}
		var hmacs, toks [][]byte
		var batches []int64
		var times []time.Time
		for rows.Next() {
			var id, batch int64
			var tok, ct []byte
			var at time.Time
			var dekVersion *int32
			if err := rows.Scan(&id, &tok, &batch, &at, &ct, &dekVersion); err != nil {
				rows.Close()
				return total, fmt.Errorf("rotatesvc: scanning row: %w", err)
			}
			cursor = id
			if h == nil {
				rows.Close()
				return total, errors.New("rotatesvc: cards were first seen since the swap, and k1 is needed to take their tokens back with them")
			}
			key, err := r.keyOfRow(h, id, tok, ct, dekVersion)
			if err != nil {
				rows.Close()
				return total, err
			}
			if other, ok := first[key]; ok {
				rows.Close()
				return total, fmt.Errorf("%w: the live index has one card twice, with two tokens (token_id %d and %d), so it cannot go back under one", ErrUniqueViolation, other, id)
			}
			first[key] = id
			hmacs, toks = append(hmacs, key[:]), append(toks, bytes.Clone(tok))
			batches, times = append(batches, batch), append(times, at)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return total, fmt.Errorf("rotatesvc: reading the cards first seen since the swap: %w", err)
		}
		if len(toks) == 0 {
			return total, nil
		}
		tag, err := tx.Exec(ctx, fmt.Sprintf(`
			INSERT INTO %[1]s_v1 AS o (pan_hmac, token, batch_id, created_at)
			SELECT * FROM unnest($1::bytea[], $2::bytea[], $3::bigint[], $4::timestamptz[])
			ON CONFLICT (pan_hmac) DO UPDATE SET token = EXCLUDED.token
			      WHERE NOT EXISTS (SELECT 1 FROM %[1]s p WHERE p.token = o.token)`, r.cfg.V1Table), hmacs, toks, batches, times)
		if err != nil {
			return total, fmt.Errorf("rotatesvc: carrying %d rows back: %w", len(toks), err)
		}
		if tag.RowsAffected() != int64(len(toks)) {
			return total, fmt.Errorf("%w: %d of %d cards have another token in %s_v1 that the live index knows too",
				ErrUniqueViolation, int64(len(toks))-tag.RowsAffected(), len(toks), r.cfg.V1Table)
		}
		total += int64(len(toks))
	}
}

// keyOfRow opens a row's card and returns its index value under h.
func (r *Rotator) keyOfRow(h *index.Hasher, id int64, rawTok, ct []byte, dekVersion *int32) (index.Key, error) {
	card, err := r.cardOfRow(id, rawTok, ct, dekVersion)
	if err != nil {
		return index.Key{}, err
	}
	defer pan.Zero(card)
	return h.Sum(card), nil
}

// SmokeTest confirms the live generation answers correctly after the swap.
//
// Section 10.1 step B5. It draws PANs from the vault and checks each resolves
// to its existing token through whatever table is now live — which, if the swap
// worked, is v2.
func (r *Rotator) SmokeTest(ctx context.Context, n int) error {
	checked, mismatches, err := r.sampledRoundTripAgainst(ctx, n, r.cfg.V1Table)
	if err != nil {
		return err
	}
	if len(mismatches) > 0 {
		return fmt.Errorf("rotatesvc: smoke test failed on %d of %d samples: %v",
			len(mismatches), checked, mismatches)
	}
	r.log.Info("smoke test passed", "samples", checked)
	return nil
}

// sampledRoundTripAgainst is sampledRoundTrip against a named live table,
// drawing its samples from the vault rather than from a v1 generation.
func (r *Rotator) sampledRoundTripAgainst(ctx context.Context, n int, table string) (int, []string, error) {
	sql := fmt.Sprintf(`
		SELECT p.token, v.pan_ct, v.dek_version
		FROM %s p JOIN %s v ON v.token = p.token
		ORDER BY random() LIMIT $1`, table, r.cfg.VaultTable)

	rows, err := r.pool.Query(ctx, sql, n)
	if err != nil {
		return 0, nil, fmt.Errorf("rotatesvc: smoke sampling: %w", err)
	}

	type sample struct {
		tok token.Token
		key index.Key
	}
	var samples []sample

	var packed [pan.PackedLen]byte
	defer clear(packed[:])
	panBuf := make([]byte, 0, pan.MaxLen)
	defer pan.Zero(panBuf[:cap(panBuf)])

	for rows.Next() {
		var rawTok, ct []byte
		var dekVer int32
		if err := rows.Scan(&rawTok, &ct, &dekVer); err != nil {
			rows.Close()
			return 0, nil, err
		}
		var s sample
		copy(s.tok[:], rawTok)

		aead, err := r.dek.aead(int(dekVer))
		if err != nil {
			rows.Close()
			return 0, nil, err
		}
		nonce := s.tok.Nonce()
		pt, err := aead.Open(nil, nonce[:], ct, nil)
		if err != nil {
			rows.Close()
			return 0, nil, err
		}
		copy(packed[:], pt)
		clear(pt)

		panBuf = panBuf[:0]
		panBuf, err = pan.Unpack(panBuf, &packed)
		clear(packed[:])
		if err != nil {
			rows.Close()
			return 0, nil, err
		}
		s.key = r.k2.Sum(panBuf)
		pan.Zero(panBuf)
		samples = append(samples, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, nil, err
	}

	var mismatches []string
	checked := 0
	for _, s := range samples {
		var gotToken []byte
		key := s.key
		q := fmt.Sprintf(`SELECT token FROM %s WHERE pan_hmac = $1`, table)
		if err := r.pool.QueryRow(ctx, q, key[:]).Scan(&gotToken); err != nil {
			mismatches = append(mismatches,
				fmt.Sprintf("token %v does not resolve under k2 (%v)", s.tok, err))
			continue
		}
		var got token.Token
		copy(got[:], gotToken)
		if got != s.tok {
			mismatches = append(mismatches,
				fmt.Sprintf("token %v resolved to %v", s.tok, got))
		}
		checked++
	}
	return checked, mismatches, nil
}

// DropRetiredTable removes the retired generation, at step C4.
//
// Section 10.1 is emphatic about the ordering: this frees 95 GB but costs the
// instant rollback. "If v1 Postgres must be dropped before soak, understand the
// cost: rollback degrades from an instant pointer flip to a 2–3 hour rebuild
// from the vault. That is a real reduction in safety, and it is the wrong place
// to save 95 GB."
func (r *Rotator) DropRetiredTable(ctx context.Context) error {
	retiredName := r.cfg.V1Table + "_v1"
	if err := r.settled(ctx); err != nil {
		return err
	}
	// Its key's check goes with it: an oid is used again some day, by another table.
	if err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DO $$ BEGIN IF to_regclass('index_key_check') IS NOT NULL THEN
			DELETE FROM index_key_check WHERE generation = '`+retiredName+`'::regclass::oid; END IF; END $$`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, fmt.Sprintf("DROP TABLE %s", retiredName))
		return err
	}); err != nil {
		return fmt.Errorf("rotatesvc: dropping %s: %w", retiredName, err)
	}
	r.log.Warn("retired generation dropped; rollback now requires a rebuild from the vault",
		"table", retiredName)
	return nil
}

// ErrNothingNext means there is no next index to give up.
var ErrNothingNext = errors.New("rotatesvc: there is no next index")

// Abandon gives up a rotation that was not swapped: it drops the next index and its check,
// and marks its k_index retired, so that the key can be removed although it is the newest.
// Its number is used by then, and the next rotation takes a higher one. The live index is
// not touched, and has every card: a dual write goes to it first, and a rollback has taken
// back what came since the swap. That is asked all the same.
//
// No service may write to the next index any more. One that does is refused its batches.
func (r *Rotator) Abandon(ctx context.Context, lockTimeout time.Duration) error {
	if lockTimeout <= 0 {
		lockTimeout = 2 * time.Second
	}
	if err := r.CanAbandon(ctx); err != nil {
		return err
	}
	if err := r.settled(ctx); err != nil {
		return err
	}
	if err := pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, fmt.Sprintf("SET LOCAL lock_timeout = '%dms'", lockTimeout.Milliseconds())); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE key_version k SET retired = true WHERE kind = 'k_index'
			AND check_value = (SELECT check_hmac FROM index_key_check WHERE generation = $1::regclass::oid)
			AND NOT EXISTS (SELECT 1 FROM index_key_check c WHERE c.generation = $2::regclass::oid AND c.check_hmac = k.check_value)`,
			r.cfg.V2Table, r.cfg.V1Table); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM index_key_check WHERE generation = $1::regclass::oid`, r.cfg.V2Table); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, fmt.Sprintf("DROP TABLE %s", r.cfg.V2Table))
		return err
	}); err != nil {
		return fmt.Errorf("rotatesvc: dropping %s: %w", r.cfg.V2Table, err)
	}
	r.log.Warn("the next index was dropped, and its k_index is not used again", "table", r.cfg.V2Table)
	return nil
}

// CanAbandon is whether there is a next index that nothing would miss.
func (r *Rotator) CanAbandon(ctx context.Context) error {
	retired, next, err := r.Tables(ctx)
	if err != nil {
		return err
	}
	if !next {
		if retired {
			return fmt.Errorf("%w: the tables are swapped. `rotate rollback` first, or finish with drop-v1", ErrNothingNext)
		}
		return fmt.Errorf("%w: %s is not there", ErrNothingNext, r.cfg.V2Table)
	}
	var alone int64
	if err := r.pool.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM %s n WHERE NOT EXISTS (SELECT 1 FROM %s o WHERE o.token = n.token)`,
		r.cfg.V2Table, r.cfg.V1Table)).Scan(&alone); err != nil {
		return fmt.Errorf("rotatesvc: whether %s has cards of its own: %w", r.cfg.V2Table, err)
	}
	if alone > 0 {
		return fmt.Errorf("rotatesvc: %s has %d tokens that %s does not have, and dropping it would lose them; nothing was dropped", r.cfg.V2Table, alone, r.cfg.V1Table)
	}
	return nil
}
