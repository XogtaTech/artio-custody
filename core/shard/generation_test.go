package shard

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// A rotation renames its own generation over the files a store has mapped. The
// store's compaction, which every clean stop runs, must leave that alone.
func TestCompactLeavesAnotherGenerationAlone(t *testing.T) {
	const partitions = 4
	f := newCompactFixture(t, partitions, 40, 5)
	mine, _ := os.ReadFile(ShardPath(f.dir, 0, partitions))
	theirs := t.TempDir()
	for p, bucket := range corpus(t, 60, partitions) {
		path := ShardPath(f.dir, p, partitions)
		if err := os.Rename(path, path+".v1"); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(writeShard(t, theirs, p, partitions, 90, bucket), path); err != nil {
			t.Fatal(err)
		}
	}
	before, _ := os.ReadFile(ShardPath(f.dir, 0, partitions))
	if _, err := f.store.Compact(f.dir); !errors.Is(err, ErrReplaced) {
		t.Fatalf("Compact = %v, want ErrReplaced", err)
	}
	if after, _ := os.ReadFile(ShardPath(f.dir, 0, partitions)); string(after) != string(before) {
		t.Error("the generation that was put there was written over")
	}
	if n := len(leftovers(t, f.dir)); n != 0 {
		t.Errorf("%d files left behind", n)
	}
	f.checkAll(t, f.store, "after a refused compaction") // it goes on serving

	// Rolled back, the files are its own again.
	for p := range partitions {
		if err := os.Rename(ShardPath(f.dir, p, partitions)+".v1", ShardPath(f.dir, p, partitions)); err != nil {
			t.Fatal(err)
		}
	}
	if back, _ := os.ReadFile(ShardPath(f.dir, 0, partitions)); string(back) != string(mine) {
		t.Fatal("not the files it had")
	}
	if _, err := f.store.Compact(f.dir); err != nil {
		t.Errorf("Compact after the rollback: %v", err)
	}
	f.checkAll(t, f.store, "compacted after the rollback")
}

// A stop does not wait for a rotation that has the directory, and a rotation's
// own files are not a compaction's.
func TestCompactDuringARotation(t *testing.T) {
	const partitions = 4
	f := newCompactFixture(t, partitions, 40, 5)
	next := filepath.Join(f.dir, "shard-000-of-004.dat.v2")
	if err := os.WriteFile(next, []byte("the generation being built"), 0o600); err != nil {
		t.Fatal(err)
	}
	release, err := LockGeneration(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.Compact(f.dir); !errors.Is(err, ErrLocked) {
		t.Fatalf("Compact = %v, want ErrLocked", err)
	}
	f.checkAll(t, f.store, "while the directory is taken")
	release()
	release()
	if _, err := f.store.Compact(f.dir); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(next); string(got) != "the generation being built" {
		t.Error("the generation being built was touched")
	}
}

func TestWatermarkIsTheLeastOfTheShards(t *testing.T) {
	dir := t.TempDir()
	var readers []*Reader
	for p, bucket := range corpus(t, 20, 3) {
		r, err := Open(writeShard(t, dir, p, 3, int64(70+p*10), bucket))
		if err != nil {
			t.Fatal(err)
		}
		readers = append(readers, r)
	}
	s, err := NewStore(readers, NewDelta(100))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got := s.Watermark(); got != 70 {
		t.Errorf("Watermark = %d, want 70", got)
	}
}
