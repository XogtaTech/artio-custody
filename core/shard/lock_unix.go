//go:build linux || darwin

package shard

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lockDir locks the directory itself, so there is no lock file for two users to
// disagree about the owner of.
func lockDir(dir string, wait bool) (release func(), err error) {
	f, err := os.Open(dir) // #nosec G304 -- the configured shard directory
	if err != nil {
		return nil, fmt.Errorf("shard: locking %s: %w", dir, err)
	}
	how := syscall.LOCK_EX
	if !wait {
		how |= syscall.LOCK_NB
	}
	for {
		err = syscall.Flock(int(f.Fd()), how)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if errors.Is(err, syscall.EWOULDBLOCK) {
		err = ErrLocked
	}
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("shard: locking %s: %w", dir, err)
	}
	return func() { _ = f.Close() }, nil
}
