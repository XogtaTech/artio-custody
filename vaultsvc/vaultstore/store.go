// Package vaultstore is the vault service's access to the vault table.
//
// The table is token -> pan_ct, range-partitioned by token. Its PRIMARY KEY is
// the global no-token-twice backstop for the whole platform — see
// docs/deviations.md for why that constraint lives here rather than on the hot
// table.
//
// Nothing in this package decrypts. It moves ciphertext; the DEK lives one
// layer up, in vaultsvc itself.
package vaultstore

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/core/token"
	"github.com/xogtatech/artio-custody/tokenizesvc/keyversions"
)

// ErrDuplicateToken means a token already exists with different ciphertext.
//
// This is the UNIQUE(token) backstop firing. It should be unreachable — tokens
// come from crypto/rand and GenerateBatch deduplicates within a batch — so it
// means either a CSPRNG failure or a caller reusing tokens, and neither should
// be retried away.
var ErrDuplicateToken = errors.New("vaultstore: token already exists")

// Store wraps a connection pool.
type Store struct {
	pool  *pgxpool.Pool
	table string
	// checks is what each DEK this process holds makes of nothing (keyversions.CheckDEK).
	checks func(version int) []byte
}

// New wraps a pool.
func New(pool *pgxpool.Pool, table string) (*Store, error) {
	if table == "" {
		table = "vault"
	}
	// The table name is interpolated into every query below, because an
	// identifier cannot be parameterised. Validate it once here rather than
	// trusting whatever configuration supplied it.
	if err := pg.CheckIdentifier("vault table", table); err != nil {
		return nil, err
	}
	return &Store{pool: pool, table: table, checks: func(int) []byte { return nil }}, nil
}

// Holding is the store for a process with these DEKs: checks gives what the one of a version
// makes of nothing (keyversions.CheckDEK), or nil for one it does not hold. A row is written
// only while the database knows that number as that key's, and has not retired it.
func (s *Store) Holding(checks func(version int) []byte) *Store {
	return &Store{pool: s.pool, table: s.table, checks: checks}
}

// Pool exposes the pool for health checks.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Row is one stored ciphertext.
type Row struct {
	Token      token.Token
	CT         []byte
	DEKVersion int
}

// Put writes ciphertexts.
//
// Idempotent on identical content: re-storing the same token with the same
// ciphertext succeeds, because AES-GCM-SIV is deterministic and a retried batch
// produces byte-identical output. A token arriving with *different* ciphertext
// is a genuine collision and fails.
//
// This must be durable before the caller records the token in pan_index. A
// pan_index row without its vault counterpart is an orphan — a token in a
// caller's hands that can never be detokenized, and section 9 is explicit that
// this is not recoverable by backfill.
func (s *Store) Put(ctx context.Context, rows []Row) error {
	if len(rows) == 0 {
		return nil
	}

	tokens := make([][]byte, len(rows))
	cts := make([][]byte, len(rows))
	versions := make([]int32, len(rows))
	checks := make([][]byte, len(rows))
	for i, r := range rows {
		if r.Token.IsZero() {
			return fmt.Errorf("vaultstore: row %d carries the reserved zero token", i)
		}
		if len(r.CT) != pg.PanCTLen {
			return fmt.Errorf("vaultstore: row %d ciphertext is %d bytes, want %d",
				i, len(r.CT), pg.PanCTLen)
		}
		v, err := dekVersion32(r.DEKVersion)
		if err != nil {
			return fmt.Errorf("vaultstore: row %d: %w", i, err)
		}
		t := r.Token
		tokens[i] = t[:]
		cts[i] = r.CT
		versions[i] = v
		checks[i] = s.checks(r.DEKVersion)
	}

	sql := fmt.Sprintf(`
		INSERT INTO %s (token, pan_ct, dek_version)
		SELECT t, c, v FROM unnest($1::bytea[], $2::bytea[], $3::int[], $4::bytea[]) AS a(t, c, v, k)
		WHERE `+mayWrite+`
		ON CONFLICT (token) DO NOTHING`, s.table)

	for try := 0; ; try++ {
		tag, err := s.pool.Exec(ctx, sql, tokens, cts, versions, checks)
		if err != nil {
			return fmt.Errorf("vaultstore: storing %d rows: %w", len(rows), noTable(err))
		}
		if int(tag.RowsAffected()) == len(rows) {
			return nil
		}
		// Something conflicted, or a DEK may not be written under. Identical content is a
		// retry and is fine; different content is a token collision and is not.
		there, err := s.verifyConflicts(ctx, rows)
		if err != nil {
			return err
		}
		if there == len(rows) {
			return nil
		}
		if try > 0 {
			return fmt.Errorf("vaultstore: %d of %d rows were not stored", len(rows)-there, len(rows))
		}
		if err := s.use(ctx, rows); err != nil {
			return err
		}
	}
}

// mayWrite is the condition of every write, in its own statement: the row's DEK is the one
// the database knows by that number, and it is not retired. keyversions.Release relies on it.
const mayWrite = `EXISTS (SELECT 1 FROM key_version n WHERE n.kind = 'dek' AND n.version = a.v AND n.check_value = a.k AND n.used AND NOT n.retired)`

// use records the DEKs of rows as used, which the first write under each needs, or says why
// it may not be.
func (s *Store) use(ctx context.Context, rows []Row) error {
	done := map[int]bool{}
	for _, r := range rows {
		if done[r.DEKVersion] {
			continue
		}
		done[r.DEKVersion] = true
		check := s.checks(r.DEKVersion)
		if check == nil {
			return fmt.Errorf("vaultstore: DEK v%d is not loaded", r.DEKVersion)
		}
		if err := keyversions.Record(ctx, s.pool, keyversions.DEK, r.DEKVersion, check, true); err != nil {
			return fmt.Errorf("vaultstore: nothing was written: %w", err)
		}
	}
	return nil
}

func noTable(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "42P01" && strings.Contains(pgErr.Message, "key_version") {
		return keyversions.ErrNoTable
	}
	return err
}

// verifyConflicts checks that every row the insert skipped already holds
// exactly the ciphertext we tried to write, and returns how many are there.
func (s *Store) verifyConflicts(ctx context.Context, rows []Row) (there int, err error) {
	want := make(map[token.Token]Row, len(rows))
	tokens := make([][]byte, 0, len(rows))
	for _, r := range rows {
		want[r.Token] = r
		t := r.Token
		tokens = append(tokens, t[:])
	}

	existing, err := s.Get(ctx, tokens)
	if err != nil {
		return 0, err
	}
	for _, got := range existing {
		w, ok := want[got.Token]
		if !ok {
			continue
		}
		if !equalBytes(got.CT, w.CT) {
			return 0, fmt.Errorf("%w: %v already holds different ciphertext; "+
				"this is a token collision, not a retry", ErrDuplicateToken, got.Token)
		}
	}
	return len(existing), nil
}

// Get returns rows for the given tokens, in token order.
//
// Sorted output because section 7's bulk path sorts tokens and merge-scans the
// token-ordered vault. Postgres compares bytea bytewise, which is the same
// order token.Compare uses, so ORDER BY here and a sort in Go agree.
func (s *Store) Get(ctx context.Context, tokens [][]byte) ([]Row, error) {
	if len(tokens) == 0 {
		return nil, nil
	}

	sql := fmt.Sprintf(`
		SELECT token, pan_ct, dek_version FROM %s
		WHERE token = ANY($1::bytea[])
		ORDER BY token`, s.table)

	rows, err := s.pool.Query(ctx, sql, tokens)
	if err != nil {
		return nil, fmt.Errorf("vaultstore: fetching %d tokens: %w", len(tokens), err)
	}
	defer rows.Close()

	out := make([]Row, 0, len(tokens))
	for rows.Next() {
		var (
			rawTok []byte
			ct     []byte
			ver    int32
		)
		if err := rows.Scan(&rawTok, &ct, &ver); err != nil {
			return nil, fmt.Errorf("vaultstore: scanning row: %w", err)
		}
		if len(rawTok) != token.Len {
			return nil, fmt.Errorf("vaultstore: token is %d bytes, want %d", len(rawTok), token.Len)
		}
		var r Row
		copy(r.Token[:], rawTok)
		r.CT = ct
		r.DEKVersion = int(ver)
		out = append(out, r)
	}
	return out, rows.Err()
}

// ErrDEKVersionRange is returned for a DEK version that the dek_version column
// (a Postgres integer) cannot hold.
var ErrDEKVersionRange = errors.New("DEK version is outside 1..2147483647, the range of the dek_version column")

// dekVersion32 converts a DEK version for the dek_version column, refusing one
// it cannot hold rather than letting it wrap into a different version.
func dekVersion32(v int) (int32, error) {
	if v < 1 || v > math.MaxInt32 {
		return 0, fmt.Errorf("%w: got %d", ErrDEKVersionRange, v)
	}
	return int32(v), nil
}

// ScanRange walks rows in token order for a half-open token range.
//
// DEK rotation streams the table this way — section 10's online re-encrypt,
// partitioned by token range so it parallelises with no shared state. onlyDEK
// restricts the scan to one DEK version, so a resumed rotation does not re-read
// rows it has already rewritten.
func (s *Store) ScanRange(ctx context.Context, lo, hi []byte, onlyDEK int, batchSize int, fn func([]Row) error) error {
	if batchSize <= 0 {
		batchSize = 10000
	}

	cursor := lo
	for {
		sql := fmt.Sprintf(`
			SELECT token, pan_ct, dek_version FROM %s
			WHERE token >= $1 AND ($2::bytea IS NULL OR token < $2)
			  AND ($3::int IS NULL OR dek_version = $3)
			ORDER BY token
			LIMIT $4`, s.table)

		var dekFilter *int32
		if onlyDEK > 0 {
			v, err := dekVersion32(onlyDEK)
			if err != nil {
				return fmt.Errorf("vaultstore: scan filter: %w", err)
			}
			dekFilter = &v
		}
		var hiArg any
		if len(hi) > 0 {
			hiArg = hi
		}

		rows, err := s.pool.Query(ctx, sql, cursor, hiArg, dekFilter, batchSize)
		if err != nil {
			return fmt.Errorf("vaultstore: scanning: %w", err)
		}

		batch := make([]Row, 0, batchSize)
		for rows.Next() {
			var (
				rawTok []byte
				ct     []byte
				ver    int32
			)
			if err := rows.Scan(&rawTok, &ct, &ver); err != nil {
				rows.Close()
				return fmt.Errorf("vaultstore: scanning row: %w", err)
			}
			var r Row
			copy(r.Token[:], rawTok)
			r.CT = ct
			r.DEKVersion = int(ver)
			batch = append(batch, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return fmt.Errorf("vaultstore: scanning: %w", err)
		}
		if len(batch) == 0 {
			return nil
		}
		if err := fn(batch); err != nil {
			return err
		}

		// Advance past the last token seen. The filter is >= so the cursor
		// needs a strict successor, or the scan repeats its last row forever.
		last := batch[len(batch)-1].Token
		cursor = successor(last[:])
		if cursor == nil {
			return nil // the whole token space is exhausted
		}
	}
}

// Rewrite replaces ciphertext for rows that already exist, under a new DEK
// version. Used only by rotation.
func (s *Store) Rewrite(ctx context.Context, rows []Row) error {
	if len(rows) == 0 {
		return nil
	}

	tokens := make([][]byte, len(rows))
	cts := make([][]byte, len(rows))
	versions := make([]int32, len(rows))
	checks := make([][]byte, len(rows))
	for i, r := range rows {
		v, err := dekVersion32(r.DEKVersion)
		if err != nil {
			return fmt.Errorf("vaultstore: row %d: %w", i, err)
		}
		t := r.Token
		tokens[i] = t[:]
		cts[i] = r.CT
		versions[i] = v
		checks[i] = s.checks(r.DEKVersion)
	}

	sql := fmt.Sprintf(`
		UPDATE %s v SET pan_ct = a.c, dek_version = a.v
		FROM unnest($1::bytea[], $2::bytea[], $3::int[], $4::bytea[]) AS a(t, c, v, k)
		WHERE v.token = a.t AND `+mayWrite, s.table)

	tag, err := s.pool.Exec(ctx, sql, tokens, cts, versions, checks)
	if err == nil && tag.RowsAffected() == 0 { // the first under this DEK, or none may be
		if err := s.use(ctx, rows); err != nil {
			return err
		}
		tag, err = s.pool.Exec(ctx, sql, tokens, cts, versions, checks)
	}
	if err != nil {
		return fmt.Errorf("vaultstore: rewriting %d rows: %w", len(rows), noTable(err))
	}
	if int(tag.RowsAffected()) != len(rows) {
		// A row that vanished mid-rotation would leave a token undecryptable
		// under either key. Nothing deletes from this table, so this is
		// corruption rather than a race.
		return fmt.Errorf("vaultstore: rewrote %d of %d rows", tag.RowsAffected(), len(rows))
	}
	return nil
}

// CountByDEKVersion reports how many rows sit under each DEK version, which is
// how a rotation knows it is finished.
func (s *Store) CountByDEKVersion(ctx context.Context) (map[int]int64, error) {
	sql := fmt.Sprintf(`SELECT dek_version, count(*) FROM %s GROUP BY 1 ORDER BY 1`, s.table)
	rows, err := s.pool.Query(ctx, sql)
	if err != nil {
		return nil, fmt.Errorf("vaultstore: counting by DEK version: %w", err)
	}
	defer rows.Close()

	out := make(map[int]int64)
	for rows.Next() {
		var ver int32
		var n int64
		if err := rows.Scan(&ver, &n); err != nil {
			return nil, err
		}
		out[int(ver)] = n
	}
	return out, rows.Err()
}

// IsUniqueViolation reports whether err is a Postgres unique constraint error.
func IsUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code == "23505"
	}
	return errors.Is(err, pgx.ErrNoRows) == false && errors.Is(err, ErrDuplicateToken)
}

// successor returns the next value after b in bytewise order, or nil if b is
// the maximum.
func successor(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	for i := len(out) - 1; i >= 0; i-- {
		if out[i] != 0xff {
			out[i]++
			return out
		}
		out[i] = 0
	}
	return nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
