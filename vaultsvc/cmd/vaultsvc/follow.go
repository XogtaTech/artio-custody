package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// database is where the pool connects, which SIGHUP can move: a failover gives
// the vault another primary, and following it must not need a restart, because
// a restart needs the DEK again and so whatever holds it. Artio Keyring's
// daemon does the same (its cmd/artio-keyringd/follow.go).
type database struct {
	at   atomic.Pointer[pgx.ConnConfig]
	pool *pgxpool.Pool
}

func openDatabase(ctx context.Context, dsn string) (*database, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	d := &database{}
	d.at.Store(cfg.ConnConfig.Copy())
	cfg.BeforeConnect = func(_ context.Context, cc *pgx.ConnConfig) error {
		*cc = *d.at.Load().Copy()
		return nil
	}
	if d.pool, err = pgxpool.NewWithConfig(ctx, cfg); err != nil {
		return nil, err
	}
	return d, nil
}

const whichDatabase = `SELECT vault_id::text, pg_is_in_recovery() FROM custody_vault`

// follow moves the pool to the database dsn names, once it has shown itself to
// be the vault id and, unless this service only read a standby, a primary. On
// any error nothing has changed.
func (d *database) follow(ctx context.Context, dsn, id string, standbyBefore bool) error {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, cfg.ConnConfig.Copy())
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(ctx) }()
	var there string
	var standby bool
	if err := conn.QueryRow(ctx, whichDatabase).Scan(&there, &standby); err != nil {
		return err
	}
	if there != id {
		return fmt.Errorf("it is the database of vault %s, and this is vault %s", there, id)
	}
	if standby && !standbyBefore {
		return errors.New("it is a standby, and this service writes: promote it first")
	}
	d.at.Store(cfg.ConnConfig)
	d.pool.Reset()
	return nil
}

// catchHangup takes SIGHUP from now on: by default the signal ends a process, and
// one that is still starting would be ended by a failover. A signal that comes
// before the service serves is acted on once it does.
func catchHangup() <-chan os.Signal {
	hangup := make(chan os.Signal, 1)
	signal.Notify(hangup, syscall.SIGHUP)
	return hangup
}

// followOnHangup re-reads the DSN file on SIGHUP and moves to the database it
// names, with the DEKs this process holds. readDSN reads the file. compare looks at those
// DEKs on the new database: a failover that lost rows can bring back ones whose DEK was
// removed since. It is moved to all the same, and says so.
func (d *database) followOnHangup(ctx context.Context, hangup <-chan os.Signal, log *slog.Logger, compare func(context.Context) error, readDSN func() (string, error)) {
	var id string
	var standby bool
	unknown := d.pool.QueryRow(ctx, whichDatabase).Scan(&id, &standby)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hangup:
			}
			err := unknown
			if err != nil {
				err = fmt.Errorf("this database did not say which vault it is, so another cannot be compared with it (`tok-schemagen -key-custody` makes the table): %w", err)
			}
			var dsn string
			if err == nil {
				dsn, err = readDSN()
			}
			if err == nil {
				err = d.follow(ctx, dsn, id, standby)
			}
			if err != nil {
				log.Error("SIGHUP: still on the database there was", "error", err.Error())
				continue
			}
			if err := compare(ctx); err != nil {
				log.Error("SIGHUP: the DEKs held here are not those of the database there is now", "error", err.Error())
			}
			at := d.at.Load()
			log.Info("SIGHUP: on the database the DSN file names now, with the DEKs this process holds", "host", at.Host, "port", at.Port)
		}
	}()
}
