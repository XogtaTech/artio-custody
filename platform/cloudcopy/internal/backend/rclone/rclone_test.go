package rclone_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/xogtatech/cloudcopy/internal/provider"
	gorclone "github.com/xogtatech/cloudcopy/internal/backend/rclone"
)

func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	switch os.Getenv("TEST_HELPER_CMD") {
	case "success":
		os.Stdout.WriteString(`{"level":"info","msg":"Transferred","stats":{"bytes":2097152,"transfers":2,"errors":0}}` + "\n")
		os.Exit(0)
	case "failure":
		os.Stderr.WriteString("rclone: failed\n")
		os.Exit(1)
	default:
		os.Exit(0)
	}
}

func mockFactory(outcome string) func(string, ...string) *exec.Cmd {
	return func(name string, args ...string) *exec.Cmd {
		cmd := exec.Command(os.Args[0], append([]string{"-test.run=TestHelperProcess", "--"}, args...)...)
		cmd.Env = append(os.Environ(),
			"GO_WANT_HELPER_PROCESS=1",
			"TEST_HELPER_CMD="+outcome,
		)
		return cmd
	}
}

func TestRCloneBackend_DryRun(t *testing.T) {
	be := gorclone.NewBackendWithFactory("rclone", mockFactory("success"))
	dest := &provider.DestURL{Full: "s3:my-bucket/prefix", Safe: "s3:my-bucket/prefix"}
	opts := &provider.CopyOptions{DryRun: true, LogLevel: "ERROR", Overwrite: "ifSourceNewer"}

	result, err := be.Copy("/source", dest, opts, nil, "job1", t.TempDir())
	if err != nil {
		t.Fatalf("Copy DryRun: %v", err)
	}
	if !result.IsDryRun {
		t.Error("expected IsDryRun=true")
	}
}

func TestRCloneBackend_IncludePatterns_Semicolon(t *testing.T) {
	var capturedArgs []string
	factory := func(name string, args ...string) *exec.Cmd {
		capturedArgs = args
		return mockFactory("success")(name, args...)
	}

	be := gorclone.NewBackendWithFactory("rclone", factory)
	dest := &provider.DestURL{Full: "s3:my-bucket/prefix"}
	opts := &provider.CopyOptions{
		IncludePattern: "*.parquet;*.orc",
		LogLevel:       "INFO",
		Overwrite:      "ifSourceNewer",
	}

	_, _ = be.Copy("/source", dest, opts, nil, "j1", t.TempDir())

	parquetFound := false
	orcFound := false
	for _, a := range capturedArgs {
		if a == "--include=*.parquet" {
			parquetFound = true
		}
		if a == "--include=*.orc" {
			orcFound = true
		}
	}
	if !parquetFound {
		t.Errorf("--include=*.parquet not in args: %v", capturedArgs)
	}
	if !orcFound {
		t.Errorf("--include=*.orc not in args: %v", capturedArgs)
	}
}

func TestRCloneBackend_BandwidthCap(t *testing.T) {
	var capturedArgs []string
	factory := func(name string, args ...string) *exec.Cmd {
		capturedArgs = args
		return mockFactory("success")(name, args...)
	}

	be := gorclone.NewBackendWithFactory("rclone", factory)
	dest := &provider.DestURL{Full: "gcs:my-bucket/path"}
	opts := &provider.CopyOptions{
		CapMbps:   200,
		LogLevel:  "INFO",
		Overwrite: "true",
	}

	_, _ = be.Copy("/source", dest, opts, nil, "j1", t.TempDir())

	// 200 Mbps = 200 * 125000 = 25000000 B/s
	found := false
	for _, a := range capturedArgs {
		if strings.HasPrefix(a, "--bwlimit=") {
			found = true
			if !strings.Contains(a, "25000000") {
				t.Errorf("bandwidth cap value wrong: %s", a)
			}
		}
	}
	if !found {
		t.Errorf("--bwlimit not in args: %v", capturedArgs)
	}
}

func TestRCloneBackend_OverwriteFalse_IgnoreExisting(t *testing.T) {
	var capturedArgs []string
	factory := func(name string, args ...string) *exec.Cmd {
		capturedArgs = args
		return mockFactory("success")(name, args...)
	}

	be := gorclone.NewBackendWithFactory("rclone", factory)
	dest := &provider.DestURL{Full: ":s3:bucket/path"}
	opts := &provider.CopyOptions{Overwrite: "false", LogLevel: "ERROR"}

	_, _ = be.Copy("/source", dest, opts, nil, "j1", t.TempDir())

	found := false
	for _, a := range capturedArgs {
		if a == "--ignore-existing" {
			found = true
		}
	}
	if !found {
		t.Errorf("--ignore-existing not in args for overwrite=false: %v", capturedArgs)
	}
}

func TestRCloneBackend_OverwriteIfSourceNewer_Update(t *testing.T) {
	var capturedArgs []string
	factory := func(name string, args ...string) *exec.Cmd {
		capturedArgs = args
		return mockFactory("success")(name, args...)
	}

	be := gorclone.NewBackendWithFactory("rclone", factory)
	dest := &provider.DestURL{Full: "gcs:bucket/path"}
	opts := &provider.CopyOptions{Overwrite: "ifSourceNewer", LogLevel: "ERROR"}

	_, _ = be.Copy("/source", dest, opts, nil, "j1", t.TempDir())

	found := false
	for _, a := range capturedArgs {
		if a == "--update" {
			found = true
		}
	}
	if !found {
		t.Errorf("--update not in args for overwrite=ifSourceNewer: %v", capturedArgs)
	}
}

func TestRCloneBackend_ConfigFileDisabled(t *testing.T) {
	var capturedEnv []string
	factory := func(name string, args ...string) *exec.Cmd {
		cmd := mockFactory("success")(name, args...)
		capturedEnv = cmd.Env
		return cmd
	}

	be := gorclone.NewBackendWithFactory("rclone", factory)
	dest := &provider.DestURL{Full: "s3:bucket/path"}
	opts := &provider.CopyOptions{Overwrite: "true", LogLevel: "ERROR"}

	_, _ = be.Copy("/source", dest, opts, nil, "j1", t.TempDir())

	for _, e := range capturedEnv {
		if e == "RCLONE_CONFIG=/dev/null" {
			return
		}
	}
	t.Errorf("RCLONE_CONFIG=/dev/null not in env — rclone config file not disabled: %v", capturedEnv)
}

func TestRCloneBackend_ExtraEnvInjected(t *testing.T) {
	var capturedEnv []string
	factory := func(name string, args ...string) *exec.Cmd {
		cmd := mockFactory("success")(name, args...)
		capturedEnv = cmd.Env
		return cmd
	}

	be := gorclone.NewBackendWithFactory("rclone", factory)
	dest := &provider.DestURL{Full: "s3:bucket"}
	opts := &provider.CopyOptions{Overwrite: "true", LogLevel: "ERROR"}
	extra := []string{
		"AWS_ACCESS_KEY_ID=AKID",
		"AWS_SECRET_ACCESS_KEY=SECRET",
	}

	_, _ = be.Copy("/source", dest, opts, extra, "j1", t.TempDir())

	for _, want := range extra {
		found := false
		for _, e := range capturedEnv {
			if e == want {
				found = true
			}
		}
		if !found {
			t.Errorf("extra env %q not injected: %v", want, capturedEnv)
		}
	}
}
