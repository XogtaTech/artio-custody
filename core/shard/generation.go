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

// LockGeneration is that for a directory that is open.
func (d *Dir) LockGeneration() (release func(), err error) { return d.lock(true) }

// lockDir locks a directory for as long as release is not called.
func lockDir(dir string, wait bool) (release func(), err error) {
	err = with(dir, func(d *Dir) error {
		release, err = d.lock(wait)
		return err
	})
	return release, err
}

// movingFile is in the shard directory while its files and the index table may be of
// different generations. Unlike the lock it outlives a rotation that was killed.
const movingFile = "generation.moving"

// ErrMoving means that a rotation was cut short with the shards moved and the table
// not. A service that opened the pair would write the rows of one generation into the
// shards of the other when it compacts.
var ErrMoving = errors.New("shard: a swap or a rollback was cut short, and the shards and the index table are not known to be of one generation. " +
	"Run rotate swap or rotate rollback, whichever is to stand. Do not delete " + movingFile)

// MarkMoving records that the files are about to move, Settled that files and table
// belong together again, and CheckSettled returns ErrMoving in between. Their callers
// hold LockGeneration.
func (d *Dir) MarkMoving() error {
	if there, err := d.Has(movingFile); err != nil || there {
		return errors.Join(err, d.sync())
	}
	f, err := d.newFile(movingFile)
	if err != nil {
		return err
	}
	return errors.Join(f.Sync(), f.Close(), d.sync())
}

// Settled ends what MarkMoving began.
func (d *Dir) Settled() error { return d.Remove(movingFile) }

// CheckSettled is described at MarkMoving.
func (d *Dir) CheckSettled() error {
	if there, err := d.Has(movingFile); err != nil {
		return err
	} else if there {
		return ErrMoving
	}
	return nil
}

// CheckSettled is that for a directory that is not open. One that is not there is settled.
func CheckSettled(dir string) error {
	if err := with(dir, (*Dir).CheckSettled); !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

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

// Extent is up to which token_id any shard was written, and how many mappings all of them
// hold.
func (s *Store) Extent() (watermark, mappings int64) {
	s.genMu.RLock()
	defer s.genMu.RUnlock()
	for _, r := range s.shards {
		if r != nil {
			watermark, mappings = max(watermark, r.Watermark()), mappings+int64(r.Len())
		}
	}
	return watermark, mappings
}
