//go:build !linux && !darwin

package hmacsvc

// syscallUmask is a no-op where umask does not exist. Listen still verifies the
// resulting socket mode and refuses to serve on a permissive one, so the check
// that matters survives.
func syscallUmask(mask int) int { return 0 }
