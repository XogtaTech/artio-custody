package pgstore

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/pg"
)

func TestCheckIndexKey(t *testing.T) {
	dsn := os.Getenv("TOKENIZATION_TEST_DSN")
	if dsn == "" {
		t.Skip("TOKENIZATION_TEST_DSN not set; run `make db-up`")
	}
	ctx := context.Background()
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	const schema = "test_check_index_key"
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), "DROP SCHEMA IF EXISTS "+schema+" CASCADE")
		pool.Close()
	})
	run := func(sql string) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	run("DROP SCHEMA IF EXISTS " + schema + " CASCADE")
	run("CREATE SCHEMA " + schema)
	run("CREATE TABLE pan_index (x int); CREATE TABLE pan_index_v2 (x int)")
	s, err := New(pool, Config{Partitions: 8})
	if err != nil {
		t.Fatal(err)
	}
	k1, k2 := index.Key{1}, index.Key{2}
	check := func(what, table string, k index.Key, want IndexKeyCheck, wantErr error) {
		t.Helper()
		got, err := s.CheckIndexKey(ctx, table, k)
		if got != want || !errors.Is(err, wantErr) {
			t.Errorf("%s: %q, %v; want %q, %v", what, got, err, want, wantErr)
		}
	}
	run("INSERT INTO pan_index VALUES (1)")
	check("cards, in a database from before the check", "pan_index", k1, "", ErrIndexKeyUnproved)
	run(pg.KeyCustodySchema)
	check("cards, and no check yet", "pan_index", k1, "", ErrIndexKeyUnproved)
	if _, err := s.CheckIndexKey(ctx, "pan_index", k2); !errors.Is(err, ErrIndexKeyUnproved) {
		t.Errorf("the first look recorded its key: %v", err)
	}
	run("TRUNCATE pan_index")
	check("the first start", "pan_index", k1, IndexKeyRecorded, nil)
	check("the next", "pan_index", k1, IndexKeyMatches, nil)
	run("INSERT INTO pan_index VALUES (1)")
	check("with cards", "pan_index", k1, IndexKeyMatches, nil)
	check("another key", "pan_index", k2, "", ErrIndexKey)
	check("the new generation's key", "pan_index_v2", k2, IndexKeyRecorded, nil)

	// A rotation's swap renames the tables, and each keeps its key.
	run("ALTER TABLE pan_index RENAME TO pan_index_retired; ALTER TABLE pan_index_v2 RENAME TO pan_index")
	check("the old key after the swap", "pan_index", k1, "", ErrIndexKey)
	check("the new key after the swap", "pan_index", k2, IndexKeyMatches, nil)

	// Nor can a role that may only read the table, which is what a service
	// needs once the check is there.
	run("DROP ROLE IF EXISTS test_check_index_reader; CREATE ROLE test_check_index_reader LOGIN PASSWORD 'x'")
	run("GRANT USAGE ON SCHEMA " + schema + " TO test_check_index_reader; GRANT SELECT ON index_key_check, pan_index TO test_check_index_reader")
	reader := cfg.Copy()
	reader.ConnConfig.User, reader.ConnConfig.Password = "test_check_index_reader", "x"
	readerPool, err := pgxpool.NewWithConfig(ctx, reader)
	if err != nil {
		t.Fatal(err)
	}
	owner := s
	if s, err = New(readerPool, Config{Partitions: 8}); err != nil {
		t.Fatal(err)
	}
	check("recorded, read by a role that may only read", "pan_index", k2, IndexKeyMatches, nil)
	check("another key, by that role", "pan_index", k1, "", ErrIndexKey)
	run("TRUNCATE index_key_check")
	if _, err := s.CheckIndexKey(ctx, "pan_index", k2); err == nil {
		t.Error("an empty index whose key could not be recorded was taken")
	}
	run("INSERT INTO pan_index VALUES (1)")
	check("cards and nothing recorded, by that role", "pan_index", k2, "", ErrIndexKeyUnproved)
	run("TRUNCATE pan_index")
	readerPool.Close()
	run("DROP OWNED BY test_check_index_reader; DROP ROLE test_check_index_reader")
	s = owner

	// A standby can compare and not record.
	run("TRUNCATE index_key_check")
	ro := cfg.Copy()
	ro.ConnConfig.RuntimeParams["default_transaction_read_only"] = "on"
	roPool, err := pgxpool.NewWithConfig(ctx, ro)
	if err != nil {
		t.Fatal(err)
	}
	defer roPool.Close()
	if s, err = New(roPool, Config{Partitions: 8}); err != nil {
		t.Fatal(err)
	}
	check("empty, on a standby", "pan_index", k2, IndexKeyUnknown, nil)
	run("INSERT INTO pan_index VALUES (1)")
	check("cards and nothing recorded, on a standby", "pan_index", k2, "", ErrIndexKeyUnproved)
}
