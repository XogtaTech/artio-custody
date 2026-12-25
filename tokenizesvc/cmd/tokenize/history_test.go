package main

import (
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// onShards are tokenize's flags for one of several shard directories.
func onShards(e *estate, dir string) []string {
	addr, admin := freeAddr(e.t), freeAddr(e.t)
	e.http, e.admin = "http://"+addr, "http://"+admin
	return []string{"-addr", addr, "-admin-addr", admin, "-dsn-file", filepath.Join(e.dir, "dsn"),
		"-hmac-socket", filepath.Join(e.dir, "h.sock"), "-shard-dir", filepath.Join(e.dir, dir), "-partitions", "8",
		"-vault-endpoint", e.vault, "-vault-credential-file", filepath.Join(e.dir, "credential"), "-allow-loopback-http",
		"-dev-allow-plaintext", "-dev-allow-unreplicated"}
}

// A failover can lose the last rows, to a standby that was behind or an older copy put
// back. The shards on this machine still have them. Their tokens are in no vault now: a
// card that is asked for again must not be given one.
func TestShardsOfRowsThatWereLost(t *testing.T) {
	for name, after := range map[string][]string{
		"none since": nil,
		// The ids go on where the database is, so new rows take the ones that were lost.
		"others since": {"4000000000000036", "4000000000000044", "4000000000000051"},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEstate(t)
			e.hmacsvc()
			e.vaultsvc()
			e.start("tokenize", "tokenize service listening", onShards(e, "shards")...)
			if _, status := e.ask("/v1/tokenize", "4000000000000002"); status != http.StatusOK {
				t.Fatal(e.log("tokenize"))
			}
			lost := []string{"4000000000000010", "4000000000000028"}
			gone, _ := e.ask("/v1/tokenize", lost...)
			e.stop("tokenize") // which writes them into the shards
			for _, sql := range []string{
				"DELETE FROM pan_index WHERE token_id > 1", "DELETE FROM vault WHERE token NOT IN (SELECT token FROM pan_index)",
				"UPDATE delta_watermark SET token_id = 0", "SELECT setval(pg_get_serial_sequence('pan_index', 'token_id'), 1)",
			} {
				if _, err := e.pool.Exec(t.Context(), sql); err != nil {
					t.Fatal(err)
				}
			}
			if after != nil { // on another machine, with shards of its own
				if out, err := program(filepath.Join(e.bin, "shardinit"), "-dir", filepath.Join(e.dir, "shards-there"), "-partitions", "8").CombinedOutput(); err != nil {
					t.Fatalf("%v\n%s", err, out)
				}
				e.start("tokenize", "tokenize service listening", onShards(e, "shards-there")...)
				if _, status := e.ask("/v1/tokenize", after...); status != http.StatusOK {
					t.Fatal(e.log("tokenize"))
				}
				e.stop("tokenize")
			}
			cmd := program(filepath.Join(e.bin, "tokenize"), onShards(e, "shards")...)
			serves := time.AfterFunc(10*time.Second, func() { _ = cmd.Process.Kill() })
			out, err := cmd.CombinedOutput()
			serves.Stop()
			if err == nil || !strings.Contains(string(out), "not of this database's history") {
				t.Fatalf("started on shards with the tokens %v, which no vault has: %v\n%s", gone, err, out)
			}
			if out, err := program(filepath.Join(e.bin, "shardinit"), "-dir", filepath.Join(e.dir, "new"), "-partitions", "8").CombinedOutput(); err != nil {
				t.Fatalf("%v\n%s", err, out)
			}
			e.start("tokenize", "tokenize service listening", onShards(e, "new")...)
			if _, status := e.ask("/v1/tokenize", append(lost, "4000000000000002")...); status != http.StatusOK {
				t.Error(e.log("tokenize"))
			}
		})
	}
}

// Shards that are only ahead of the record are of this history: a compaction was cut short
// between the two.
func TestShardsAheadOfTheRecordAreTaken(t *testing.T) {
	e := newEstate(t)
	e.hmacsvc()
	e.vaultsvc()
	e.start("tokenize", "tokenize service listening", onShards(e, "shards")...)
	want, _ := e.ask("/v1/tokenize", "4000000000000002", "4000000000000010")
	e.stop("tokenize")
	if _, err := e.pool.Exec(t.Context(), "UPDATE delta_watermark SET token_id = 0"); err != nil {
		t.Fatal(err)
	}
	e.start("tokenize", "tokenize service listening", onShards(e, "shards")...)
	if got, status := e.ask("/v1/tokenize", "4000000000000002", "4000000000000010"); status != http.StatusOK || strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("%d %v, and they were %v", status, got, want)
	}
}
