package shard

import (
	"errors"
	"fmt"
	"os"
)

// ErrReplaced means the shard files are not the ones this store was opened from:
// a rotation put another generation in their place. The store goes on serving
// what it has mapped, and must not write that over what replaced it.
var ErrReplaced = errors.New("shard: the shard files were replaced by another generation since they were opened")

// ErrLocked means another process has the shard directory (LockGeneration) and a
// compaction did not wait for it.
var ErrLocked = errors.New("shard: a rotation has the shard directory")

// LockGeneration takes the shard directory for one process, so that which
// generation is in it, and which index table that generation is for, change
// together for whoever looks. A rotation holds it from the first file it moves
// to the rename of the tables; a service holds it while it opens the shards and
// reads the rows after them; a compaction while it moves its files into place.
// It waits for whoever has it. The kernel gives it back when a process ends,
// however it ends. release may be called again.
func LockGeneration(dir string) (release func(), err error) { return lockDir(dir, true) }

// replaced reports whether any shard file is another than the one opened.
func replaced(shards []*Reader, paths []string) error {
	for p, r := range shards {
		if r == nil || r.path != paths[p] {
			continue // nothing was opened from there
		}
		now, err := os.Stat(paths[p])
		if err != nil {
			return fmt.Errorf("%w: %w", ErrReplaced, err)
		}
		if !os.SameFile(r.file, now) {
			return fmt.Errorf("%w: %s", ErrReplaced, paths[p])
		}
	}
	return nil
}

// Watermark is the token_id up to which every shard holds the rows of its
// partition: the least of theirs. The generation a rotation built stops where the
// rotation began, whatever was compacted into the other one meanwhile, so rows
// after this and not after the database's watermark are what a start has to read.
func (s *Store) Watermark() int64 {
	s.genMu.RLock()
	defer s.genMu.RUnlock()
	var least int64
	first := true
	for _, r := range s.shards {
		if r != nil && (first || r.Watermark() < least) {
			least, first = r.Watermark(), false
		}
	}
	return least
}
