//go:build linux || darwin

package shard

import (
	"errors"
	"fmt"
	"syscall"
)

// lock locks the directory itself, so there is no lock file for two users to
// disagree about the owner of.
func (d *Dir) lock(wait bool) (release func(), err error) {
	f, err := d.root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("shard: locking %s: %w", d.path, err)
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
		return nil, fmt.Errorf("shard: locking %s: %w", d.path, err)
	}
	return func() { _ = f.Close() }, nil
}
