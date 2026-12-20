package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// A -dual-write-key-version that does not fit the 16 bits it is stored in is
// refused at startup instead of wrapping to another version. run() reads the
// process's flags, so the check runs in a child process.
func TestDualWriteKeyVersionOutOfRangeIsRefused(t *testing.T) {
	if v := os.Getenv("TOKENIZE_TEST_KEY_VERSION"); v != "" {
		os.Args = []string{"tokenize", "-admin-addr=", "-dual-write-key-version=" + v}
		if err := run(); err != nil {
			os.Stderr.WriteString("run: " + err.Error() + "\n")
		}
		os.Exit(0)
	}
	for _, v := range []string{"65536", "-1"} {
		cmd := exec.Command(os.Args[0], "-test.run=^TestDualWriteKeyVersionOutOfRangeIsRefused$") // #nosec G204 -- re-executes this test binary // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- test-only: re-runs this test binary (os.Args[0]) with a fixed -test.run pattern
		cmd.Env = append(os.Environ(), "TOKENIZE_TEST_KEY_VERSION="+v)
		out, _ := cmd.CombinedOutput()
		if !strings.Contains(string(out), "-dual-write-key-version must be between 0 and 65535") {
			t.Errorf("version %s was not refused:\n%s", v, out)
		}
	}
}
