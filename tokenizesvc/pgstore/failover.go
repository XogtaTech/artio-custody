package pgstore

import (
	"context"
	"errors"
	"fmt"
)

// ErrFailedOver means the database's address leads to another primary than the one this
// process began with, or to an older copy of it. The delta and the shards have the rows of
// the first one, and some of those can be lost: a start compares them (CheckHistory).
var ErrFailedOver = errors.New("pgstore: the database failed over, or an older copy was put back, since this service started")

// place is where a primary is in its log. A promotion begins a new timeline, and on one
// timeline the position only grows.
type place struct {
	timeline string // empty on a standby
	flushed  int64
}

func (s *Store) place(ctx context.Context) (p place, err error) {
	err = s.pool.QueryRow(ctx, `SELECT CASE WHEN pg_is_in_recovery() THEN '' ELSE left(pg_walfile_name(pg_current_wal_flush_lsn()), 8) END,
		CASE WHEN pg_is_in_recovery() THEN 0 ELSE (pg_current_wal_flush_lsn() - '0/0')::bigint END`).Scan(&p.timeline, &p.flushed)
	if err != nil {
		return p, fmt.Errorf("pgstore: reading the log's position: %w", err)
	}
	return p, nil
}

// moved is whether a primary at now can be the one that was at p.
func (p place) moved(now place) bool {
	if p.timeline == "" || now.timeline == "" {
		return false // of a standby there is nothing to lose: what it has, it has when it is promoted
	}
	return now.timeline != p.timeline || now.flushed < p.flushed
}

// Follow remembers which primary this is, and returns what tells, each time it is called,
// whether it still is: ErrFailedOver, or an error if the database did not answer.
func (s *Store) Follow(ctx context.Context) (still func(context.Context) error, err error) {
	was, err := s.place(ctx)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context) error {
		now, err := s.place(ctx)
		if err != nil {
			return err
		}
		if was.moved(now) {
			return ErrFailedOver
		}
		if now.timeline != "" {
			was = now
		}
		return nil
	}, nil
}
