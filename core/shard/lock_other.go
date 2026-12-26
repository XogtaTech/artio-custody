//go:build !linux && !darwin

package shard

// lock does nothing on a platform no service runs on.
func (d *Dir) lock(bool) (release func(), err error) { return func() {}, nil }
