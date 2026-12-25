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

// anotherServer makes the estate's database able to say that it was started again.
func (e *estate) anotherServer() (again func()) {
	e.t.Helper()
	sql := func(s string) {
		e.t.Helper()
		if _, err := e.pool.Exec(e.t.Context(), s); err != nil {
			e.t.Fatal(err)
		}
	}
	sql(`CREATE TABLE server_start (at timestamptz); INSERT INTO server_start SELECT pg_catalog.pg_postmaster_start_time();
		CREATE FUNCTION pg_postmaster_start_time() RETURNS timestamptz LANGUAGE sql AS 'SELECT at FROM server_start'`)
	e.file("dsn", e.dsn+",pg_catalog") // so that the function is found before PostgreSQL's own
	return func() { sql("UPDATE server_start SET at = at + interval '1 second'") }
}

// A service whose database fails over behind the same address ends, and does not go on
// answering from rows that can be lost.
func TestARunningServiceSeesAnotherServer(t *testing.T) {
	e := newEstate(t)
	again := e.anotherServer()
	e.hmacsvc()
	e.vaultsvc()
	e.start("tokenize", "tokenize service listening", onShards(e, "shards")...)
	time.Sleep(2500 * time.Millisecond)
	if _, status := e.ask("/v1/tokenize", "4000000000000002"); status != http.StatusOK {
		t.Fatalf("it did not stay on the server it began with:\n%s", e.log("tokenize"))
	}
	again()
	ended := make(chan error, 1)
	cmd := e.up["tokenize"]
	go func() { ended <- cmd.Wait() }()
	select {
	case err := <-ended:
		delete(e.up, "tokenize")
		if err == nil || !strings.Contains(e.log("tokenize"), "failed over") {
			t.Errorf("%v\n%s", err, e.log("tokenize"))
		}
	case <-time.After(10 * time.Second):
		t.Errorf("it goes on:\n%s", e.log("tokenize"))
	}
}

// Lost rows must not be hidden for good: compacted together with rows that came after the
// failover, and recorded on the new server, they would pass for its own.
func TestLostRowsAreNotCompacted(t *testing.T) {
	e := newEstate(t)
	again := e.anotherServer()
	e.hmacsvc()
	e.vaultsvc()
	e.start("tokenize", "tokenize service listening", onShards(e, "shards")...)
	lost, _ := e.ask("/v1/tokenize", "4000000000000002")
	if _, err := e.pool.Exec(t.Context(), "TRUNCATE pan_index, vault"); err != nil {
		t.Fatal(err)
	}
	again()
	// In the second it has: a card that the new server has, and a stop, which compacts.
	if _, status := e.ask("/v1/tokenize", "4000000000000010"); status != http.StatusOK {
		t.Fatal(e.log("tokenize"))
	}
	e.stop("tokenize")
	var recorded int64
	if err := e.pool.QueryRow(t.Context(), "SELECT token_id FROM delta_watermark").Scan(&recorded); err != nil || recorded != 0 {
		t.Errorf("a compaction up to %d was recorded, %v", recorded, err)
	}
	e.start("tokenize", "tokenize service listening", onShards(e, "shards")...)
	if got, status := e.ask("/v1/tokenize", "4000000000000002"); status != http.StatusOK || got[0] == lost[0] {
		t.Errorf("%d: the card has the token %v again, which no vault has", status, got)
	}
}
