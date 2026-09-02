package rotatesvc

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/xogtatech/snook-custody/core/index"
	"github.com/xogtatech/snook-custody/core/pan"
	"github.com/xogtatech/snook-custody/core/token"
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
}

func (c Checksum) String() string {
	return fmt.Sprintf("%s: count=%d sum=%d min=%d max=%d distinct_tokens=%d",
		c.Table, c.Count, c.SumID, c.MinID, c.MaxID, c.Distinct)
}

// Checksum computes the aggregate for one generation.
func (r *Rotator) Checksum(ctx context.Context, table string) (Checksum, error) {
	c := Checksum{Table: table}
	sql := fmt.Sprintf(`
		SELECT count(*), coalesce(sum(token_id),0), coalesce(min(token_id),0),
		       coalesce(max(token_id),0), count(DISTINCT token)
		FROM %s`, table)
	if err := r.pool.QueryRow(ctx, sql).
		Scan(&c.Count, &c.SumID, &c.MinID, &c.MaxID, &c.Distinct); err != nil {
		return c, fmt.Errorf("rotatesvc: checksumming %s: %w", table, err)
	}
	return c, nil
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
func (r *Rotator) Verify(ctx context.Context, sampleSize int) (VerifyReport, error) {
	start := time.Now()
	var rep VerifyReport

	v1, err := r.Checksum(ctx, r.cfg.V1Table)
	if err != nil {
		return rep, err
	}
	v2, err := r.Checksum(ctx, r.cfg.V2Table)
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

// Swap renames the two generations, at step B4.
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
	attempt := 0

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

		if time.Now().After(deadline) {
			// Section 10.1's abort criterion: "Rename cannot acquire lock
			// after 5 minutes of retries — roll back pointer flip, abort."
			return fmt.Errorf("rotatesvc: could not acquire the rename lock after %v "+
				"and %d attempts; roll the shard pointer back and abort: %w",
				retryFor, attempt, err)
		}

		r.log.Warn("swap attempt failed, retrying",
			"attempt", attempt, "error", err)
		select {
		case <-time.After(time.Second):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (r *Rotator) trySwap(ctx context.Context, lockTimeout time.Duration, retiredName string) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx,
		fmt.Sprintf("SET LOCAL lock_timeout = '%dms'", lockTimeout.Milliseconds())); err != nil {
		return err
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

	return tx.Commit(ctx)
}

// Rollback reverses a swap, for a failed smoke test.
func (r *Rotator) Rollback(ctx context.Context, lockTimeout time.Duration) error {
	if lockTimeout <= 0 {
		lockTimeout = 2 * time.Second
	}
	retiredName := r.cfg.V1Table + "_v1"

	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx,
		fmt.Sprintf("SET LOCAL lock_timeout = '%dms'", lockTimeout.Milliseconds())); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		fmt.Sprintf("ALTER TABLE %s RENAME TO %s", r.cfg.V1Table, r.cfg.V2Table)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		fmt.Sprintf("ALTER TABLE %s RENAME TO %s", retiredName, r.cfg.V1Table)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(
		`SELECT setval(pg_get_serial_sequence('%s', 'token_id'),
		                GREATEST((SELECT coalesce(max(token_id),0) FROM %s), 1))`,
		r.cfg.V1Table, r.cfg.V1Table)); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return err
	}
	r.log.Warn("swap rolled back; v1 is live again", "live", r.cfg.V1Table)
	return nil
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
	if _, err := r.pool.Exec(ctx, fmt.Sprintf("DROP TABLE IF EXISTS %s", retiredName)); err != nil {
		return fmt.Errorf("rotatesvc: dropping %s: %w", retiredName, err)
	}
	r.log.Warn("retired generation dropped; rollback now requires a rebuild from the vault",
		"table", retiredName)
	return nil
}
