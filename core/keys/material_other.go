//go:build !linux && !darwin

package keys

import (
	"fmt"
	"runtime"
)

// allocRegion falls back to an ordinary Go allocation on platforms without
// mmap, and reports that it is neither locked nor off-heap.
//
// This exists so the package compiles everywhere, not so it can be deployed
// everywhere. Both target platforms — linux/amd64 on UCS and linux/arm64 in
// development containers — take the unix path.
func allocRegion(n int) ([]byte, bool, error) {
	return make([]byte, n), false, fmt.Errorf(
		"%w: %s has no mmap path; key material will sit on the Go heap",
		ErrNotLocked, runtime.GOOS)
}

func freeRegion(b []byte, locked bool) error { return nil }
