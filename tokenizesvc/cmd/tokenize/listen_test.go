package main

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// The startup matrix: address × client CA × TLS, through run() with its real
// flags, in a child process because run() reads the process's flag set. An
// accepted listener gets as far as the next refusal, that no database is
// configured.
func TestListenerNeedsAClientCAUnlessLoopback(t *testing.T) {
	if args := os.Getenv("TOKENIZE_TEST_ARGS"); args != "" {
		os.Args = append([]string{"tokenize", "-admin-addr="}, strings.Split(args, " ")...)
		if err := run(); err != nil {
			os.Stderr.WriteString("run: " + err.Error() + "\n")
		}
		os.Exit(0)
	}
	start := func(t *testing.T, args ...string) string {
		t.Helper()
		cmd := exec.Command(os.Args[0], "-test.run=^TestListenerNeedsAClientCAUnlessLoopback$") // #nosec G204 -- re-executes this test binary // nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- test-only: re-runs this test binary (os.Args[0]) with a fixed -test.run pattern
		cmd.Env = append(os.Environ(), "TOKENIZE_TEST_ARGS="+strings.Join(args, " "),
			"TOKENIZE_DSN=", "TOKENIZE_DSN_FILE=")
		out, _ := cmd.CombinedOutput()
		return string(out)
	}
	const accepted = "no database configured"
	tls := []string{"-tls-cert=cert.pem", "-tls-key=key.pem"}

	for _, addr := range []string{
		"127.0.0.1:8081", "127.9.9.9:8081", "[::1]:8081", "[::ffff:127.0.0.1]:8081",
		"localhost:8081", "LOCALHOST:8081",
	} {
		t.Run("loopback "+addr, func(t *testing.T) {
			for _, args := range [][]string{{"-dev-allow-plaintext"}, tls, append(tls, "-client-ca=ca.pem")} {
				if out := start(t, append(args, "-addr="+addr)...); !strings.Contains(out, accepted) {
					t.Errorf("%v was refused:\n%s", args, out)
				}
			}
		})
	}
	for _, addr := range []string{
		"0.0.0.0:8081", "[::]:8081", ":8081", "192.0.2.10:8081", "[2001:db8::1]:8081",
		"[fe80::1%eth0]:8081", "[::ffff:192.0.2.10]:8081", "tokenize:8081",
		"localhost.example.com:8081", "127.0.0.1.example.com:8081",
	} {
		t.Run("network "+addr, func(t *testing.T) {
			for _, args := range [][]string{{"-dev-allow-plaintext"}, tls} {
				if out := start(t, append(args, "-addr="+addr)...); !strings.Contains(out, "without -client-ca") {
					t.Errorf("%v without -client-ca was not refused naming it:\n%s", args, out)
				}
			}
			// Over plaintext the CA would be ignored.
			if out := start(t, "-dev-allow-plaintext", "-client-ca=ca.pem", "-addr="+addr); !strings.Contains(out, "without -tls-cert and -tls-key") {
				t.Errorf("-client-ca over plaintext was not refused:\n%s", out)
			}
			if out := start(t, append(tls, "-client-ca=ca.pem", "-addr="+addr)...); !strings.Contains(out, accepted) {
				t.Errorf("with TLS and -client-ca was refused:\n%s", out)
			}
		})
	}
	if out := start(t, "-dev-allow-plaintext", "-addr=8081"); !strings.Contains(out, "is not host:port") {
		t.Errorf("an address with no port was not refused:\n%s", out)
	}
}
