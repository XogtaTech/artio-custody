// Command shardinit creates an empty shard for every partition.
//
// A fresh install has no shards, and the tokenize service refuses to start
// without them — deliberately, because an absent shard directory and an empty
// one are very different situations. An absent one usually means the mount
// failed, and starting anyway would resolve every PAN from the delta alone,
// silently re-tokenizing the entire corpus.
//
// So bootstrapping is an explicit step:
//
//	go run ./core/cmd/shardinit -dir /var/lib/tokenization/shards -partitions 64
//
// Existing shards are never overwritten.
package main

import (
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/xogtatech/artio-custody/core/pg"
	"github.com/xogtatech/artio-custody/core/shard"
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
		dir        = flag.String("dir", "", "directory to create shards in")
		partitions = flag.Int("partitions", pg.DefaultPartitions,
			"partition count; must match the schema")
		watermark = flag.Int64("watermark", 0,
			"token_id boundary these shards contain up to; 0 for a fresh install")
	)
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("tok-shardinit", version)
		return
	}

	if err := run(*dir, *partitions, *watermark); err != nil {
		fmt.Fprintln(os.Stderr, "shardinit:", err)
		os.Exit(1)
	}
}

func run(dir string, partitions int, watermark int64) error {
	if dir == "" {
		return errors.New("-dir is required")
	}
	if partitions < 1 {
		return fmt.Errorf("-partitions must be at least 1, got %d", partitions)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("creating %s: %w", dir, err)
	}

	if err := shard.CheckSettled(dir); err != nil {
		return err
	}

	created, skipped := 0, 0
	for p := 0; p < partitions; p++ {
		path := shard.ShardPath(dir, p, partitions)

		// Never overwrite. A populated shard replaced by an empty one loses
		// every mapping it held, and the delta will not cover them — the
		// watermark says they were already compacted.
		if _, err := os.Stat(path); err == nil {
			skipped++
			continue
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("checking %s: %w", path, err)
		}

		w, err := shard.Create(path, shard.CreateOptions{
			Partition:  p,
			Partitions: partitions,
			Watermark:  watermark,
		})
		if err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		created++
	}

	fmt.Printf("shardinit: %d created, %d already present, in %s\n", created, skipped, dir)
	return nil
}
