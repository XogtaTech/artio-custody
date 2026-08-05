//go:build linux || darwin

package keys

import (
	"fmt"
	"syscall"
)

// allocRegion returns an anonymous private mapping of at least n bytes and
// attempts to pin it into physical memory.
//
// The mapping is deliberately not a Go heap allocation. The design is explicit
// about why: the runtime copies and relocates []byte and string values, so a
// key held in an ordinary slice ends up with copies scattered across the heap
// that outlive any zeroization the code performs, and every one of those copies
// lands in a heap dump. Memory obtained through mmap is invisible to the
// collector — never scanned, never moved, never duplicated.
func allocRegion(n int) ([]byte, bool, error) {
	b, err := syscall.Mmap(-1, 0, n,
		syscall.PROT_READ|syscall.PROT_WRITE,
		syscall.MAP_ANON|syscall.MAP_PRIVATE)
	if err != nil {
		return nil, false, fmt.Errorf("keys: mmap %d bytes: %w", n, err)
	}

	if err := syscall.Mlock(b); err != nil {
		// The region is usable but swappable. Whether that is acceptable is
		// the caller's decision, so hand back the mapping along with the
		// failure rather than tearing it down here.
		return b, false, fmt.Errorf("%w: %v "+
			"(needs CAP_IPC_LOCK or a raised RLIMIT_MEMLOCK; "+
			"in containers add --cap-add IPC_LOCK --ulimit memlock=-1)",
			ErrNotLocked, err)
	}
	return b, true, nil
}

func freeRegion(b []byte, locked bool) error {
	if locked {
		if err := syscall.Munlock(b); err != nil {
			return fmt.Errorf("keys: munlock: %w", err)
		}
	}
	if err := syscall.Munmap(b); err != nil {
		return fmt.Errorf("keys: munmap: %w", err)
	}
	return nil
}
