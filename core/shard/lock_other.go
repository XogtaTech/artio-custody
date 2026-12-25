//go:build !linux && !darwin

package shard

// lockDir does nothing on a platform no service runs on.
func lockDir(string, bool) (release func(), err error) { return func() {}, nil }
