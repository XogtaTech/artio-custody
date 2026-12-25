// Package keyversions is what a vault's database knows of the versions its keys have had:
// table key_version, which every custody of the keys writes and none can do without.
//
// A key's number is written on rows, and the numbers of the keys come from outside: Vault's
// KV, or a key set, either of which can be an older copy that was put back. So the database
// keeps a value that only the key itself gives for each number, for ever, and compares. It
// is also where a version is retired before it is removed, so that no write is under way
// or begins under a key that is about to go.
package keyversions

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/xogtatech/artio-custody/core/gcmsiv"
	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/keys"
	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/core/token"
)

// The two kinds of key, by the names core gives them.
const (
	Index = string(keys.PurposeIndex)
	DEK   = string(keys.PurposeDEK)
)

var (
	// ErrOtherKey means a number is another key's. One of the two came from an older
	// copy: of the keys, or of the database.
	ErrOtherKey = errors.New("keyversions: this version is recorded with another key")
	// ErrRetired means the version was retired: it is being removed, or its next index
	// was abandoned. Nothing is written under it again.
	ErrRetired = errors.New("keyversions: this version was retired")
	// ErrNoTable means the database is from before the table.
	ErrNoTable = errors.New("keyversions: this database has no key_version: apply `tok-schemagen -key-custody`")
)

// DB is a pool, a connection or a transaction.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Version is a row of the table.
type Version struct {
	Kind    string
	Version int
	Check   []byte
	// Used is whether anything was ever written under it, or was about to be.
	Used bool
	// Retired is for good: a number is not used again.
	Retired bool
}

func (v Version) String() string { return fmt.Sprintf("%s.%d", v.Kind, v.Version) }

// CheckValue is what a key makes of an input that belongs to nothing, which says nothing
// of the key and is another for every other one. For k_index it is the value the index
// tables have too: index.CheckPAN. For a DEK it is the tag of an empty message under the
// nonce of the zero token, which no card has.
func CheckValue(kind string, key []byte) ([]byte, error) {
	switch kind {
	case DEK:
		aead, err := gcmsiv.New(key)
		if err != nil {
			return nil, err
		}
		return CheckDEK(aead), nil
	case Index:
		ring, err := keys.NewRing(keys.PurposeIndex, false)
		if err != nil {
			return nil, err
		}
		k, err := ring.Load(keys.PurposeIndex, 1, bytes.Clone(key))
		if err != nil {
			return nil, err
		}
		defer func() { _ = k.Destroy() }()
		h, err := index.NewHasher(k)
		if err != nil {
			return nil, err
		}
		sum := h.Sum(index.CheckPAN)
		return sum[:], nil
	}
	return nil, fmt.Errorf("keyversions: there is no kind %q", kind)
}

// CheckDEK is CheckValue for a DEK that is loaded.
func CheckDEK(aead *gcmsiv.AEAD) []byte {
	var none [gcmsiv.NonceSize]byte
	return aead.Seal(nil, none[:], nil, []byte("artio-custody dek check value"))
}

func code(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func explain(err error) error {
	if code(err) == "42P01" { // undefined_table
		return ErrNoTable
	}
	return err
}

// All are the versions the database knows of, or those of one kind.
func All(ctx context.Context, db DB, kind string) ([]Version, error) {
	rows, err := db.Query(ctx, `SELECT kind, version, check_value, used, retired FROM key_version WHERE $1 IN ('', kind) ORDER BY kind, version`, kind)
	if err != nil {
		return nil, explain(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Version])
	return out, explain(err)
}

// Highest is the highest version of a kind there ever was, or zero.
func Highest(ctx context.Context, db DB, kind string) (int, error) {
	all, err := All(ctx, db, kind)
	if err != nil || len(all) == 0 {
		return 0, err
	}
	return all[len(all)-1].Version, nil
}

// Find is one version, or nil.
func Find(ctx context.Context, db DB, kind string, version int) (*Version, error) {
	all, err := All(ctx, db, kind)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].Version == version {
			return &all[i], nil
		}
	}
	return nil, nil
}

// Compare is ErrOtherKey if the database knows the number as another key's, and ErrRetired
// if it was retired and toWrite. It writes nothing: a key that is still to be proved, by
// rows or an index, is compared before that and recorded after it.
func Compare(ctx context.Context, db DB, kind string, version int, check []byte, toWrite bool) error {
	got, err := Find(ctx, db, kind, version)
	switch {
	case err != nil:
		return fmt.Errorf("keyversions: reading %s.%d: %w", kind, version, err)
	case got == nil:
		return nil
	case !bytes.Equal(got.Check, check):
		return fmt.Errorf("%w: %s. Either these keys or this database is an older copy that was put back", ErrOtherKey, got)
	case toWrite && got.Retired:
		return fmt.Errorf("%w: %s", ErrRetired, got)
	}
	return nil
}

// Record writes a version and what its key makes of nothing, or compares with what is
// written. A standby compares, and writes nothing: a version it does not have yet is no
// error there. used marks it as used from here on, which a retired one cannot be.
//
// What is there already is not written again: a commit waits for the standby, and a start
// with nothing to record does not need one.
func Record(ctx context.Context, db DB, kind string, version int, check []byte, used bool) error {
	if got, err := Find(ctx, db, kind, version); err != nil {
		return fmt.Errorf("keyversions: reading %s.%d: %w", kind, version, err)
	} else if got != nil && (got.Used || !used) {
		return Compare(ctx, db, kind, version, check, used)
	}
	_, err := db.Exec(ctx, `INSERT INTO key_version AS k (kind, version, check_value, used) VALUES ($1, $2, $3, $4)
		ON CONFLICT (kind, version) DO UPDATE SET used = true
		WHERE excluded.used AND NOT k.used AND NOT k.retired AND k.check_value = excluded.check_value`, kind, version, check, used)
	if err != nil && code(err) != "25006" { // read_only_sql_transaction, a standby
		return fmt.Errorf("keyversions: recording %s.%d: %w", kind, version, explain(err))
	}
	return Compare(ctx, db, kind, version, check, used)
}

// Note records a version that is not used yet, and does not wait for the standby. If a
// failover loses the line, whoever starts next writes it again, and the first write under
// the version waits as every write does.
func Note(ctx context.Context, db DB, kind string, version int, check []byte) error {
	if got, err := Find(ctx, db, kind, version); err != nil || got != nil {
		return errors.Join(err, Compare(ctx, db, kind, version, check, false))
	}
	err := pgx.BeginFunc(ctx, db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SET LOCAL synchronous_commit = local`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO key_version (kind, version, check_value) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, kind, version, check)
		return err
	})
	if err != nil && code(err) != "25006" { // a standby
		return fmt.Errorf("keyversions: recording %s.%d: %w", kind, version, explain(err))
	}
	return Compare(ctx, db, kind, version, check, false)
}

// OfIndex is the version of the k_index an index table was built with, or zero if the
// table has no check value or the database does not know the key's number.
func OfIndex(ctx context.Context, db DB, table string) (int, error) {
	var v int
	err := db.QueryRow(ctx, `SELECT k.version FROM key_version k JOIN index_key_check c ON c.check_hmac = k.check_value
		WHERE k.kind = $1 AND c.generation = to_regclass($2)::oid ORDER BY k.version DESC LIMIT 1`, Index, table).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return v, explain(err)
}

// indexes are the tables an index can be: the live one, the retired and the next, which has
// a name of its own in each rotation.
const indexes = `(SELECT oid::regclass::text t FROM pg_class WHERE relkind IN ('p', 'r') AND relname ~ '^pan_index(_v[0-9]+)?$'
	AND relnamespace = current_schema()::regnamespace) i`

// Needed is whether anything in the database is under a version: a card sealed with that
// DEK, which reads the whole vault when there is none, or an index built with that
// k_index. An index with cards and without a check value could be any key's, so it needs
// them all.
func Needed(ctx context.Context, db DB, kind string, version int) (needed bool, err error) {
	if kind == DEK {
		err = db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM vault WHERE dek_version = $1)`, version).Scan(&needed)
	} else {
		err = db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM index_key_check c, key_version k, `+indexes+`
			WHERE c.generation = to_regclass(t)::oid AND k.kind = $1 AND k.version = $2 AND k.check_value = c.check_hmac)`, kind, version).Scan(&needed)
		if err == nil && !needed {
			var unknown []string
			if unknown, err = Unproved(ctx, db); len(unknown) > 0 {
				err = fmt.Errorf("%s has cards, and nothing says which k_index it was built with. For the live index and the next one `rotate prove` records it; "+
					"a retired one goes with `rotate drop-v1`", unknown[0])
			}
		}
	}
	if err != nil {
		return true, fmt.Errorf("keyversions: what is under %s.%d: %w", kind, version, explain(err))
	}
	return needed, nil
}

// Unproved are the index tables with cards and no check value.
func Unproved(ctx context.Context, db DB) ([]string, error) {
	rows, err := db.Query(ctx, `SELECT t FROM `+indexes+` WHERE NOT EXISTS (SELECT 1 FROM index_key_check c WHERE c.generation = to_regclass(t)::oid)`)
	if err != nil {
		return nil, explain(err)
	}
	tables, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, explain(err)
	}
	var out []string
	for _, t := range tables {
		if err := pg.CheckIdentifier("index table", t); err != nil {
			return nil, err
		}
		var cards bool
		// The finding is false: nothing from outside is in the statement. t is the name of a
		// table in pg_class, chosen by the pattern in indexes, which has letters, digits and
		// underscores alone, and CheckIdentifier refuses any other. A table cannot be a parameter.
		query := fmt.Sprintf(`SELECT EXISTS (SELECT 1 FROM %s)`, t) // nosemgrep: go.lang.security.audit.database.string-formatted-query.string-formatted-query
		if err := db.QueryRow(ctx, query).Scan(&cards); err != nil {
			return nil, err
		}
		if cards {
			out = append(out, t)
		}
	}
	return out, nil
}

// Key is a key of the vault, as whoever makes or changes a key set has it.
type Key struct {
	Kind     string
	Version  int
	Material []byte
}

func (k Key) String() string { return fmt.Sprintf("%s.%d", k.Kind, k.Version) }

// Fits is an error if a key is not what the database has under its number: the value
// recorded for it, and for a DEK the rows as well. used is whether anything is under it.
func Fits(ctx context.Context, db DB, k Key) (check []byte, used bool, err error) {
	if check, err = CheckValue(k.Kind, k.Material); err != nil {
		return nil, false, err
	}
	if err := Compare(ctx, db, k.Kind, k.Version, check, false); err != nil {
		return nil, false, err
	}
	if k.Kind == Index {
		err = db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM index_key_check c, `+indexes+`
			WHERE c.generation = to_regclass(t)::oid AND c.check_hmac = $1)`, check).Scan(&used)
		return check, used, explain(err)
	}
	aead, err := gcmsiv.New(k.Material)
	if err != nil {
		return nil, false, err
	}
	rows, err := db.Query(ctx, `SELECT token, pan_ct FROM vault WHERE dek_version = $1 LIMIT 100`, k.Version)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var tok, ct []byte
		if err := rows.Scan(&tok, &ct); err != nil {
			return nil, false, err
		}
		if len(tok) != token.Len {
			return nil, false, errors.New("keyversions: a row's token is not the length the schema gives it")
		}
		nonce := token.Token(tok).Nonce()
		card, err := aead.Open(nil, nonce[:], ct, nil)
		if err != nil {
			return nil, false, fmt.Errorf("keyversions: %s does not open a card that is recorded under it: it is not the key that sealed it", k)
		}
		clear(card)
		used = true
	}
	return check, used, rows.Err()
}

// Cover is an error if anything in the database is under a key that is not among these, or
// if one of them is not what the database has under its number. It is asked before these
// are the only ones there are, and reads the whole vault.
func Cover(ctx context.Context, db DB, held []Key) error {
	unknown, err := Unproved(ctx, db)
	if err != nil {
		return err
	}
	if len(unknown) > 0 {
		return fmt.Errorf("keyversions: %s has cards, and nothing says which k_index it was built with: `rotate prove` records it", unknown[0])
	}
	var deks []int
	var checks [][]byte
	for _, k := range held {
		check, _, err := Fits(ctx, db, k)
		if err != nil {
			return err
		}
		if k.Kind == DEK {
			deks = append(deks, k.Version)
		} else {
			checks = append(checks, check)
		}
	}
	var version int
	err = db.QueryRow(ctx, `SELECT dek_version FROM vault WHERE dek_version <> ALL ($1) LIMIT 1`, deks).Scan(&version)
	if err == nil {
		return fmt.Errorf("keyversions: cards are sealed under dek.%d, which is not among these keys", version)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	var table string
	err = db.QueryRow(ctx, `SELECT t FROM index_key_check c, `+indexes+` WHERE c.generation = to_regclass(t)::oid AND c.check_hmac <> ALL ($1) LIMIT 1`, checks).Scan(&table)
	if err == nil {
		return fmt.Errorf("keyversions: %s was built with a k_index that is not among these keys", table)
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return explain(err)
	}
	return nil
}

// ErrInUse means a version is the one new cards are sealed under, as far as the database
// knows.
var ErrInUse = errors.New("keyversions: no newer version was used, so new cards are sealed under this one")

// Release makes sure that nothing is under a version and nothing can come under it, and
// returns true then: its key can go. The order is what makes that sure:
//
//  1. It is marked retired. vaultsvc's writes have that condition in their statement, and
//     so has what records a new index, so none that begins now is under it.
//  2. Those under way are waited for. A write takes its lock on the table before it looks
//     at the condition, so once this one has had a lock that waits for all of them, every
//     write either is done, or sees the mark.
//  3. Only then are the rows read, all of them.
//
// If something is under it after all, the mark is taken back. A run that is cut short
// leaves it, and the next one goes on.
//
// settled is asked before the mark and before the answer: a standby of another history may
// confirm both, and a failover to it would bring rows back.
//
// say is called with a sentence for the operator before the mark is set, if a service can be
// sealing under the version.
func Release(ctx context.Context, db DB, kind string, version int, settled func(context.Context) error, say func(string)) (bool, error) {
	if err := settled(ctx); err != nil {
		return false, err
	}
	was, err := Find(ctx, db, kind, version)
	if err != nil {
		return false, err
	}
	if was == nil {
		return false, fmt.Errorf("keyversions: the database knows no %s.%d", kind, version)
	}
	if !was.Retired {
		// Asked first without the mark, which would stop a service that writes under it.
		if needed, err := Needed(ctx, db, kind, version); err != nil || needed {
			return false, err
		}
		if kind == DEK && was.Used {
			var newest int
			if err := db.QueryRow(ctx, `SELECT coalesce(max(version), 0) FROM key_version WHERE kind = $1 AND used AND NOT retired`, DEK).Scan(&newest); err != nil {
				return false, fmt.Errorf("keyversions: which DEK is the newest in use: %w", err)
			}
			if newest > version {
				say(fmt.Sprintf("Every vaultsvc has to seal under dek.%d now, or a newer one. One that was not started again since the rotation, or has "+
					"-current-dek %d, refuses every new card from here on, and is not ready.", newest, version))
			}
		}
		tag, err := db.Exec(ctx, `UPDATE key_version k SET retired = true WHERE kind = $1 AND version = $2
			AND (kind <> $3 OR NOT used OR EXISTS (SELECT 1 FROM key_version n WHERE n.kind = k.kind AND n.version > k.version AND n.used AND NOT n.retired))`,
			kind, version, DEK)
		if err != nil {
			return false, fmt.Errorf("keyversions: retiring %s: %w", was, err)
		}
		if tag.RowsAffected() == 0 {
			return false, fmt.Errorf("%w: %s", ErrInUse, was)
		}
	}
	table := "vault"
	if kind == Index {
		table = "index_key_check"
	}
	if err := waitForWrites(ctx, db, table); err != nil {
		return false, err
	}
	needed, err := Needed(ctx, db, kind, version)
	if err != nil {
		return false, err
	}
	if needed {
		if !was.Retired {
			if _, err := db.Exec(ctx, `UPDATE key_version SET retired = false WHERE kind = $1 AND version = $2`, kind, version); err != nil {
				return false, fmt.Errorf("keyversions: %s has rows, and is still marked retired: %w", was, err)
			}
		}
		return false, nil
	}
	return true, settled(ctx)
}

// waitForWrites returns once every transaction that was writing to a table has ended. New
// ones wait behind it, so it asks for its lock for a moment at a time.
func waitForWrites(ctx context.Context, db DB, table string) error {
	for deadline := time.Now().Add(5 * time.Minute); ; {
		err := func() error {
			tx, err := db.Begin(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if _, err := tx.Exec(ctx, `SET LOCAL lock_timeout = '2s'`); err != nil {
				return err
			}
			// ONLY: a write to a partition locks the table it was addressed to.
			_, err = tx.Exec(ctx, `LOCK TABLE ONLY `+pgx.Identifier{table}.Sanitize()+` IN SHARE MODE`)
			return err
		}()
		if err == nil {
			return nil
		}
		if code(err) != "55P03" || time.Now().After(deadline) { // lock_not_available
			return fmt.Errorf("keyversions: waiting for the writes to %s that are under way: %w", table, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(4 * time.Second):
		}
	}
}
