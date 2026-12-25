package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/tokenizesvc/keyversions"
	"github.com/xogtatech/artio-custody/tokenizesvc/pgstore"
	"github.com/xogtatech/artio-keyring/kms/set"
)

// database is the vault's, which knows the versions the keys have had and what is under them.
// It is opened when it is first asked.
type database struct {
	log          *slog.Logger
	dsnFile      string
	unreplicated bool
	pool         *pgxpool.Pool
	kms          *time.Timer // which ends the command, and does not run while the database is asked
}

// asked stops that timer, and starts it again when the answer is there.
func (d *database) asked() (done func()) {
	d.kms.Stop()
	return func() { d.kms.Reset(kmsTimeout) }
}

func (d *database) flags(fs *flag.FlagSet) {
	fs.StringVar(&d.dsnFile, "dsn-file", "", "the file with the DSN of the vault's primary database, for what changes which keys there are: "+
		"init, add and remove, the activate after them, and tidy")
	fs.BoolVar(&d.unreplicated, "dev-allow-unreplicated", false, "go on without a confirmed synchronous standby, for development and tests only")
}

func (d *database) close() {
	d.kms.Stop()
	if d.pool != nil {
		d.pool.Close()
	}
}

func (d *database) open(ctx context.Context) (*pgxpool.Pool, error) {
	if d.pool != nil {
		return d.pool, nil
	}
	if d.dsnFile == "" {
		return nil, errors.New("-dsn-file is needed: the vault's database says which versions its keys have had, and what is under them")
	}
	dsn, err := keys.ReadSecretFile(d.dsnFile)
	if err != nil {
		return nil, fmt.Errorf("-dsn-file: %w", err)
	}
	defer clear(dsn)
	d.pool, err = pgxpool.New(ctx, string(dsn))
	return d.pool, err
}

// settled is whether a commit is confirmed by a standby that will have it after a failover.
func (d *database) settled(ctx context.Context) error {
	db, err := d.open(ctx)
	if err != nil {
		return err
	}
	store, err := pgstore.New(db, pgstore.Config{Partitions: 1})
	if err != nil {
		return err
	}
	if d.unreplicated {
		d.log.Warn("replication gate disabled — a failover can bring rows back under a key that is removed")
		store = store.AllowUnreplicated()
	}
	return store.RequireSynchronousReplication(ctx)
}

func (d *database) say(what string) { fmt.Fprintln(os.Stderr, what) }

// is refuses the database of another vault.
func (d *database) is(ctx context.Context, vault string) error {
	db, err := d.open(ctx)
	if err != nil {
		return err
	}
	var there string
	if err := db.QueryRow(ctx, `SELECT vault_id::text FROM custody_vault`).Scan(&there); err != nil {
		return fmt.Errorf("which vault -dsn-file is of: %w", err)
	}
	if there != vault {
		return fmt.Errorf("-dsn-file is the database of vault %s, and the keys are for %s", there, vault)
	}
	return nil
}

func (d *database) covers(ctx context.Context, vault string, have set.Keys) error {
	defer d.asked()()
	if err := d.is(ctx, vault); err != nil {
		return err
	}
	held := make([]keyversions.Key, 0, len(have))
	for n, k := range have {
		held = append(held, keyversions.Key{Kind: n.Kind, Version: n.Version, Material: k})
	}
	return keyversions.Cover(ctx, d.pool, held)
}

func (d *database) highest(ctx context.Context, kind string) (int, error) {
	defer d.asked()()
	db, err := d.open(ctx)
	if err != nil {
		return 0, err
	}
	return keyversions.Highest(ctx, db, kind)
}

func (d *database) needed(ctx context.Context, n set.Key, key []byte) (bool, error) {
	defer d.asked()()
	db, err := d.open(ctx)
	if err != nil {
		return true, err
	}
	// Before the first write, which would wait for a standby that is not there.
	if err := d.settled(ctx); err != nil {
		return true, err
	}
	// The keys tell whether it is the database of this vault, as removing gives no id.
	check, used, err := keyversions.Fits(ctx, db, keyversions.Key{Kind: n.Kind, Version: n.Version, Material: key})
	if err != nil {
		return true, err
	}
	if err := keyversions.Record(ctx, db, n.Kind, n.Version, check, used); err != nil {
		return true, err
	}
	free, err := keyversions.Release(ctx, db, n.Kind, n.Version, d.settled, d.say)
	return !free, err
}

func (d *database) disposable(ctx context.Context, n set.Key) (bool, error) {
	defer d.asked()()
	db, err := d.open(ctx)
	if err != nil {
		return false, err
	}
	v, err := keyversions.Find(ctx, db, n.Kind, n.Version)
	if err != nil || v == nil {
		return false, err
	}
	return !v.Used || (n.Kind == keyversions.Index && v.Retired), nil // rotate abandon retires it
}

// activating records the keys that come, once each is tried on what is under its number, and
// releases again the ones that go: rows can have come since the set was prepared.
func (d *database) activating(ctx context.Context, vault string, added set.Keys, removed []set.Key) error {
	defer d.asked()()
	if err := d.is(ctx, vault); err != nil {
		return err
	}
	if err := d.settled(ctx); err != nil {
		return err
	}
	for n, k := range added {
		check, used, err := keyversions.Fits(ctx, d.pool, keyversions.Key{Kind: n.Kind, Version: n.Version, Material: k})
		if err != nil {
			return err
		}
		if err := keyversions.Record(ctx, d.pool, n.Kind, n.Version, check, used); err != nil {
			return err
		}
	}
	for _, n := range removed {
		free, err := keyversions.Release(ctx, d.pool, n.Kind, n.Version, d.settled, d.say)
		if err != nil {
			return err
		}
		if !free {
			return fmt.Errorf("rows of the vault need %s again", n)
		}
	}
	return nil
}
