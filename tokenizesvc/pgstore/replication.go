package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Section 9's ordering rule:
//
//	Never release a token to a caller before its mapping is durable on both
//	sides.
//
// Without it, a primary that dies after emitting but before the WAL reaches DR
// leaves a token in the caller's hands that no site has a record of. That card
// can never be detokenized, and it is not recoverable by backfill because the
// mapping never existed anywhere else.
//
// Postgres enforces the durability half: with synchronous_standby_names set and
// synchronous_commit at on or stronger, COMMIT blocks until the standby has
// flushed the WAL. What Postgres cannot enforce is that the setting is still
// there. The design is explicit that the runbook must say not to clear it under
// pressure — which means something has to notice when it has been.
//
// That is what this file is for.

// ErrReplicationNotEnforced means the database is not configured to block
// commits on a standby, so assignment must not proceed.
var ErrReplicationNotEnforced = errors.New("pgstore: synchronous replication is not being enforced")

// ReplicationStatus describes what the primary is actually doing.
type ReplicationStatus struct {
	// SynchronousCommit is the server-wide setting. on or remote_apply is
	// required: local and off do not wait for a standby at all, and
	// remote_write waits only for the standby's OS buffers (see Enforcing).
	SynchronousCommit string

	// SynchronousStandbyNames is the standby set. Empty means no commit ever
	// waits, whatever synchronous_commit says.
	SynchronousStandbyNames string

	// SyncStandbys are the standbys currently in sync or quorum state.
	SyncStandbys []string

	// AsyncStandbys are connected but not counted for synchronous commit.
	// Useful in diagnostics: a standby present here but absent from
	// SyncStandbys is usually a name mismatch with synchronous_standby_names.
	AsyncStandbys []string

	// AheadStandbys are synchronous and of another history, and UnprovedStandbys have
	// not yet shown that they are not (standby.go). Neither counts.
	AheadStandbys, UnprovedStandbys []string

	// InRecovery is true on a standby. The assignment path must never run
	// against one — tokens are assigned once, at the primary.
	InRecovery bool

	version int // server_version_num
}

// Enforcing reports whether a commit will actually wait for a standby to make
// it durable.
//
// remote_write is not in the accepted set. It guarantees only that the
// standby's operating system has the WAL in its buffers; a standby OS crash
// loses it, which is exactly the orphaned token section 9 exists to prevent.
// The 50M measurement (artio-ingest docs/measurements/50m-ebcdic) recorded
// this as an open finding — "on is the correct floor" — and Artio Keyring's
// gate already refuses it; this one accepted it until now. on waits for the
// standby's fsync, which is what makes promotion safe.
func (r ReplicationStatus) Enforcing() bool {
	if r.InRecovery || r.SynchronousStandbyNames == "" {
		return false
	}
	switch r.SynchronousCommit {
	case "remote_apply", "on":
		return len(r.SyncStandbys) > 0 && len(r.AheadStandbys) == 0
	default:
		// local and off acknowledge on the primary's own flush; remote_write on
		// the standby's OS buffers, which a standby crash loses.
		return false
	}
}

// Explain describes why replication is or is not being enforced, for an
// operator reading a startup failure at 3am.
func (r ReplicationStatus) Explain() string {
	switch {
	case r.InRecovery:
		return "this server is in recovery; it is a standby, and tokens are assigned only at the primary"
	case r.SynchronousStandbyNames == "":
		return "synchronous_standby_names is empty, so no commit waits for a standby — " +
			"section 9 requires this to be set, and the runbook says not to clear it under pressure"
	case r.SynchronousCommit == "local" || r.SynchronousCommit == "off":
		return fmt.Sprintf("synchronous_commit is %q, which acknowledges on the primary's "+
			"own flush and never waits for DR", r.SynchronousCommit)
	case r.SynchronousCommit == "remote_write":
		return `synchronous_commit is "remote_write", which guarantees only that the ` +
			`standby's OS buffers hold the WAL; a standby OS crash loses it. "on" is the floor`
	case len(r.AheadStandbys) > 0:
		return fmt.Sprintf("standby %v is ahead of this primary, so it has rows that this one lacks, and would confirm "+
			"commits that it never applies. This primary's host may have been brought back from an older image. "+
			"Do not assign here: the newer rows are on the standby", r.AheadStandbys)
	case len(r.SyncStandbys) == 0 && len(r.UnprovedStandbys) > 0:
		return fmt.Sprintf("standby %v is connected and has not yet applied what this primary had written when it connected. "+
			"It counts once it has. If it never does, its replay is paused, or it is of another history than this primary", r.UnprovedStandbys)
	case len(r.SyncStandbys) == 0 && len(r.AsyncStandbys) > 0:
		return fmt.Sprintf("standbys %v are connected but none is in sync state; "+
			"synchronous_standby_names is %q — check the application_name each standby reports",
			r.AsyncStandbys, r.SynchronousStandbyNames)
	case len(r.SyncStandbys) == 0:
		return "no standby is connected; assignment must stop until one returns, " +
			"or degrade to lookup-only for known PANs"
	default:
		return fmt.Sprintf("synchronous_commit=%s with standbys %v in sync",
			r.SynchronousCommit, r.SyncStandbys)
	}
}

// ReplicationStatus reads the primary's current replication state.
func (s *Store) ReplicationStatus(ctx context.Context) (ReplicationStatus, error) {
	var r ReplicationStatus

	err := s.pool.QueryRow(ctx, `
		SELECT current_setting('synchronous_commit', true),
		       current_setting('synchronous_standby_names', true),
		       pg_is_in_recovery(), current_setting('server_version_num')::int`).
		Scan(&r.SynchronousCommit, &r.SynchronousStandbyNames, &r.InRecovery, &r.version)
	if err != nil {
		return r, fmt.Errorf("pgstore: reading replication settings: %w", err)
	}
	r.SynchronousStandbyNames = strings.TrimSpace(r.SynchronousStandbyNames)

	if r.InRecovery {
		return r, nil
	}

	// The standbys' positions first and the primary's after them, or one that keeps up
	// would seem to be ahead: the rows are read before a result is computed from them.
	rows, err := s.pool.Query(ctx,
		`SELECT coalesce(application_name, ''), coalesce(sync_state, 'unknown'),
		        pid, coalesce(backend_start, 'epoch'),
		        coalesce(flush_lsn - '0/0', 0)::bigint, coalesce(replay_lsn - '0/0', 0)::bigint,
		        (pg_current_wal_flush_lsn() - '0/0')::bigint
		   FROM pg_stat_replication`)
	if err != nil {
		return r, fmt.Errorf("pgstore: reading pg_stat_replication: %w", err)
	}
	defer rows.Close()

	var synced []standbyNow
	var primary int64
	for rows.Next() {
		var n standbyNow
		if err := rows.Scan(&n.name, &n.state, &n.conn.pid, &n.conn.since, &n.flush, &n.replay, &primary); err != nil {
			return r, fmt.Errorf("pgstore: scanning pg_stat_replication: %w", err)
		}
		switch n.state {
		case "sync", "quorum":
			synced = append(synced, n)
		default:
			r.AsyncStandbys = append(r.AsyncStandbys, n.name)
		}
	}
	if err := rows.Err(); err != nil {
		return r, err
	}
	r.SyncStandbys, r.AheadStandbys, r.UnprovedStandbys = s.standbys.judge(synced, primary)
	return r, nil
}

// standbyWait is how long a batch waits for a standby that has just connected to show
// that it follows. One that keeps up needs moments; a caller that is refused tries again.
const standbyWait = 2 * time.Second

// settledStatus is ReplicationStatus, asked again for a while when all that is missing is
// that proof.
func (s *Store) settledStatus(ctx context.Context) (ReplicationStatus, error) {
	for deadline := time.Now().Add(standbyWait); ; {
		r, err := s.ReplicationStatus(ctx)
		if err != nil || r.Enforcing() || len(r.UnprovedStandbys) == 0 || len(r.AheadStandbys) > 0 || time.Now().After(deadline) {
			return r, err
		}
		if r.version >= 170000 && s.standbys.push() {
			// In no table and of no transaction, so a refusal after it has changed nothing.
			if _, err := s.pool.Exec(ctx, `SELECT pg_logical_emit_message(false, 'artio-custody', '', true)`); err != nil {
				return r, fmt.Errorf("pgstore: asking the standby how far it is: %w", err)
			}
		}
		select {
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			return r, ctx.Err()
		}
	}
}

// RequireSynchronousReplication fails unless a commit would actually wait for a
// standby.
//
// Called at startup and again before each batch assigns. Section 9 is explicit
// that this is a hard gate in the assignment path and not a dashboard alert:
// the correct behaviour when the standby drops is to stop assigning new tokens,
// because every token assigned in that window is one that may not survive a
// failover.
//
// Lookups of already-known PANs remain safe — they release nothing new — which
// is the "degrade to lookup-only" option the design offers.
func (s *Store) RequireSynchronousReplication(ctx context.Context) error {
	if s.skipReplicationGate {
		return nil
	}
	status, err := s.settledStatus(ctx)
	if err != nil {
		return err
	}
	if !status.Enforcing() {
		return fmt.Errorf("%w: %s", ErrReplicationNotEnforced, status.Explain())
	}
	return nil
}

// AllowUnreplicated returns a Store that skips the replication gate.
//
// This exists for the single-primary development database and for the initial
// load in section 9, which deliberately runs with async replication plus a
// single verification barrier at the end. It must not be used for steady-state
// assignment: every token released without a confirmed standby is one that can
// go missing on failover, and nothing downstream will ever be able to tell.
func (s *Store) AllowUnreplicated() *Store {
	clone := *s
	clone.skipReplicationGate = true
	return &clone
}
