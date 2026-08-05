//go:build linux || darwin

package hmacsvc

import "syscall"

// syscallUmask sets the process umask and returns the previous value.
//
// Used to create the listening socket with restrictive permissions from the
// start. chmod after bind would leave a window — however short — in which
// anything on the host could connect to the process holding k_index.
//
// umask is process-global, so this is only safe because Listen is called once
// during startup, before any other goroutine runs. It is not safe to call from
// a running server.
func syscallUmask(mask int) int { return syscall.Umask(mask) }
