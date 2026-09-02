package pg

import (
	"fmt"
	"strings"
	"testing"

	"github.com/xogtatech/snook-custody/core/index"
)

// The one property that cannot be checked by reading the SQL: the emitted
// bounds must place a key in the same partition the Go routing sends it to.
// Verified end to end against a live Postgres by `make db-verify`; this checks
// the generator's own arithmetic without needing a database.
func TestEmittedBoundsMatchRouting(t *testing.T) {
	for _, n := range []int{2, 32, 64} {
		sql := Schema(Config{Partitions: n})

		for i := 1; i < n; i++ {
			k := index.PartitionLowerBound(i, n)
			lit := byteaLiteral(k[:])

			// Each interior bound appears twice: as the upper bound of
			// partition i-1 and the lower bound of partition i. That is what
			// makes the ranges contiguous with no gap.
			if got := strings.Count(sql, "FROM ("+lit+")"); got != 1 {
				t.Errorf("n=%d bound %d: appears as a lower bound %d times, want 1", n, i, got)
			}
			if got := strings.Count(sql, "TO ("+lit+")"); got != 1 {
				t.Errorf("n=%d bound %d: appears as an upper bound %d times, want 1", n, i, got)
			}
		}

		if got := strings.Count(sql, "FROM (MINVALUE)"); got != 2 {
			t.Errorf("n=%d: %d MINVALUE bounds, want 2 (one per table)", n, got)
		}
		if got := strings.Count(sql, "TO (MAXVALUE)"); got != 2 {
			t.Errorf("n=%d: %d MAXVALUE bounds, want 2 (one per table)", n, got)
		}
	}
}

func TestPartitionCount(t *testing.T) {
	for _, n := range []int{1, 4, 64} {
		sql := Schema(Config{Partitions: n})
		for _, table := range []string{"pan_index", "vault"} {
			want := n
			got := strings.Count(sql, fmt.Sprintf("PARTITION OF %s FOR VALUES", table))
			if got != want {
				t.Errorf("n=%d %s: %d partitions, want %d", n, table, got, want)
			}
		}
	}
}

// ON CONFLICT (pan_hmac) only matches a constraint on pan_hmac alone. Adding
// any other column to it silently breaks the concurrent assignment path in
// section 5 — the insert fails at runtime with "no unique or exclusion
// constraint matching the ON CONFLICT specification", which is exactly the bug
// this test exists to prevent recurring.
func TestPanHmacUniqueIsExactlyOneColumn(t *testing.T) {
	sql := Schema(Config{Partitions: 8})
	if !strings.Contains(sql, "UNIQUE (pan_hmac)") {
		t.Error("pan_index is missing UNIQUE (pan_hmac)")
	}
	if strings.Contains(sql, "UNIQUE (pan_hmac,") {
		t.Error("UNIQUE (pan_hmac) has extra columns; ON CONFLICT (pan_hmac) will not match it")
	}
}

// The global no-token-twice backstop. It lives on the vault because token is
// that table's partition key; a unique index on a partitioned table must
// contain the partition key, so it cannot live on pan_index.
func TestVaultPrimaryKeyIsToken(t *testing.T) {
	sql := Schema(Config{Partitions: 8})
	if !strings.Contains(sql, "PRIMARY KEY (token)") {
		t.Error("vault is missing PRIMARY KEY (token)")
	}
}

func TestSuffixNamesASecondGeneration(t *testing.T) {
	sql := Schema(Config{Partitions: 4, Suffix: "_v2"})
	for _, want := range []string{
		"CREATE TABLE pan_index_v2 (",
		"CREATE TABLE vault_v2 (",
		"CREATE TABLE pan_index_v2_p000 PARTITION OF pan_index_v2",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("suffixed schema is missing %q", want)
		}
	}
	// The rotation build must not collide with the live table.
	if strings.Contains(sql, "CREATE TABLE pan_index (") {
		t.Error("suffixed schema also creates the unsuffixed table")
	}
}

func TestTablespacesAreApplied(t *testing.T) {
	sql := Schema(Config{Partitions: 2, IndexTablespace: "fast", VaultTablespace: "bulk"})
	if !strings.Contains(sql, "TABLESPACE fast") {
		t.Error("index tablespace not applied")
	}
	if !strings.Contains(sql, "TABLESPACE bulk") {
		t.Error("vault tablespace not applied")
	}
}

// The design says 24 bytes for pan_ct; constant-width PAN packing makes it 26.
// Pinning the value here means the number cannot drift away from the schema
// check constraint without someone noticing.
func TestPanCTLen(t *testing.T) {
	if PanCTLen != 26 {
		t.Errorf("PanCTLen = %d, want 26 (10-byte packed PAN + 16-byte tag)", PanCTLen)
	}
	sql := Schema(Config{Partitions: 2})
	if !strings.Contains(sql, "octet_length(pan_ct) = 26") {
		t.Error("schema does not constrain pan_ct to 26 bytes")
	}
}
