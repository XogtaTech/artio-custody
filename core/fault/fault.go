//go:build !faultinject

package fault

// The no-op implementation. See names.go for what these points mean and why
// the injecting version is behind a build tag.

// Point is a no-op in any binary not built with -tags faultinject.
//
// It takes the name so that call sites read the same either way, and returns an
// error so that the injecting build can fail the caller without the call site
// needing to know whether injection is compiled in.
func Point(name string) error { return nil }

// Enabled reports whether injection is compiled in. Tests use it to skip
// themselves rather than silently pass against a binary that cannot fail.
func Enabled() bool { return false }
