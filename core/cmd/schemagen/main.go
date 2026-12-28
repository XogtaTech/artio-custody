// Command schemagen emits the database DDL.
//
// The partition bounds must agree with the shard routing in core/index, so the
// schema is generated rather than maintained by hand. Regenerate after any
// change to the partition count:
//
//	go run ./core/cmd/schemagen -partitions 64 > deploy/postgres/schema.sql
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/xogtatech/artio-custody/core/pg"
)

// version is set at link time, as the estate release does:
//
//	-ldflags "-X main.version=1.3.0.1.0.0.0-1"
//
// In a platform release it is this repository's full version,
// <semver>.<platform>.<service pack>-<build>; a build any other way says dev.
var version = "dev"

func main() {
	var (
		partitions = flag.Int("partitions", pg.DefaultPartitions,
			"number of range partitions; must match the tokenize service's shard count")
		suffix = flag.String("suffix", "",
			"table name suffix, e.g. _v2 for a rotation generation (section 10.1)")
		indexTablespace = flag.String("index-tablespace", "",
			"tablespace for pan_index partitions")
		vaultTablespace = flag.String("vault-tablespace", "",
			"tablespace for vault partitions")
	)
	keyCustody := flag.Bool("key-custody", false,
		"print only the tables that a database made by an earlier release may lack: those of the reveal counters, of export approvals and of key custody; safe to apply again")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("tok-schemagen", version)
		return
	}

	if *keyCustody {
		fmt.Print(pg.LaterTables)
		return
	}

	if *partitions < 1 {
		fmt.Fprintln(os.Stderr, "schemagen: -partitions must be at least 1")
		os.Exit(2)
	}

	fmt.Print(pg.Schema(pg.Config{
		Partitions:      *partitions,
		Suffix:          *suffix,
		IndexTablespace: *indexTablespace,
		VaultTablespace: *vaultTablespace,
	}))
}
