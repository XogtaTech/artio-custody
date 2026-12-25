package pgstore

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrFailedOver means the database's address leads to another PostgreSQL than the one this
// process began with, or to the same one started again: from an older copy, as far as it
// can tell. The delta and the shards have the rows of the first one, and some of those can
// be lost: a start compares them (CheckHistory).
var ErrFailedOver = errors.New("pgstore: the database failed over or was started again since this service started")

// server is which PostgreSQL answers. A standby has no timeline of its own to go by.
type server struct {
	started  time.Time
	timeline string
}

func (s *Store) server(ctx context.Context) (v server, err error) {
	err = s.pool.QueryRow(ctx, `SELECT pg_postmaster_start_time(),
		CASE WHEN pg_is_in_recovery() THEN '' ELSE left(pg_walfile_name(pg_current_wal_flush_lsn()), 8) END`).Scan(&v.started, &v.timeline)
	if err != nil {
		return v, fmt.Errorf("pgstore: reading which server this is: %w", err)
	}
	return v, nil
}

// is whether v can be s. A standby that was promoted without a restart is: what it has, it
// had.
func (v server) is(s server) bool {
	return v.started.Equal(s.started) && (v.timeline == s.timeline || v.timeline == "" || s.timeline == "")
}

// Begin remembers which server this is, before a row is read from it.
func (s *Store) Begin(ctx context.Context) error {
	v, err := s.server(ctx)
	if err == nil {
		s.began = &v
	}
	return err
}

// Still is ErrFailedOver once the server is another than at Begin, or an error if none
// answered.
func (s *Store) Still(ctx context.Context) error {
	v, err := s.server(ctx)
	if err != nil {
		return err
	}
	if s.began != nil && !v.is(*s.began) {
		return ErrFailedOver
	}
	return nil
}
