//go:build linux || darwin

package shard

import (
	"fmt"
	"os"
	"syscall"
)

// mapFile maps f read-only and returns the whole file.
//
// Section 8 is specific about why this is mmap and not a heap read. Sorted
// immutable regions mean the kernel page cache decides residency, Go's GC never
// walks the structure, and restart is instant rather than a multi-minute
// rebuild. At 500M rows the forward shards are around 10 GB; reading that into
// the heap would both stall startup and hand the collector ten gigabytes to
// scan on every cycle.
func mapFile(f *os.File) ([]byte, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("shard: stat: %w", err)
	}
	size := fi.Size()
	if size == 0 {
		return nil, fmt.Errorf("shard: %s is empty", f.Name())
	}
	if size != int64(int(size)) {
		return nil, fmt.Errorf("shard: %s is too large to map on this platform", f.Name())
	}

	b, err := syscall.Mmap(int(f.Fd()), 0, int(size),
		syscall.PROT_READ, syscall.MAP_SHARED)
	if err != nil {
		return nil, fmt.Errorf("shard: mmap %s: %w", f.Name(), err)
	}
	return b, nil
}

func unmapFile(b []byte) error {
	if b == nil {
		return nil
	}
	if err := syscall.Munmap(b); err != nil {
		return fmt.Errorf("shard: munmap: %w", err)
	}
	return nil
}
