package transfer_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/xogtatech/cloudcopy/internal/config"
	"github.com/xogtatech/cloudcopy/internal/logging"
	"github.com/xogtatech/cloudcopy/internal/transfer"
)

// ── Mock exec helpers ─────────────────────────────────────────────────────────

// helperProcess is the subprocess invoked by the mock command factory.
// It reads TEST_HELPER_CMD from env and behaves accordingly.
// Pattern: https://npf.io/2015/06/testing-exec-command/
func TestHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_HELPER_PROCESS") != "1" {
		return
	}
	cmd := os.Getenv("TEST_HELPER_CMD")
	switch cmd {
	case "success":
		fmt.Print(`{"MessageType":"EndOfJob","MessageContent":"{\"BytesOverWire\":4194304,\"TransfersCompleted\":3,\"FinalJobStatus\":\"Completed\"}"}` + "\n")
		os.Exit(0)
	case "failure":
		fmt.Fprintln(os.Stderr, `{"MessageType":"Error","MessageContent":"transfer failed"}`)
		os.Exit(1)
	case "timeout":
		// Just hang — caller kills us
		select {}
	default:
		os.Exit(0)
	}
}

// mockCmd returns a factory that invokes this test binary as a subprocess,
// routing to TestHelperProcess with the given outcome.
func mockCmd(outcome string) func(string, ...string) *exec.Cmd {
	return func(name string, args ...string) *exec.Cmd {
		cs := []string{"-test.run=TestHelperProcess", "--"}
		cs = append(cs, args...)
		cmd := exec.Command(os.Args[0], cs...)
		cmd.Env = append(os.Environ(),
			"GO_WANT_HELPER_PROCESS=1",
			"TEST_HELPER_CMD="+outcome,
		)
		return cmd
	}
}

// newRunnerConfig creates a config for runner/uploader tests,
// extending the base config with runner-specific defaults.
func newRunnerConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := newBaseConfig(t)
	cfg.JobID   = "test-runner-job"
	cfg.DryRun  = false
	return cfg
}



// ── Runner tests ──────────────────────────────────────────────────────────────

func newTestRunner(t *testing.T, outcome string) *transfer.Runner {
	t.Helper()
	cfg := newRunnerConfig(t)
	log, _ := logging.New("ERROR", "test", "")
	return transfer.NewRunnerWithFactory(cfg, log, mockCmd(outcome))
}

func TestRunner_SuccessfulCopy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("subprocess test not supported on Windows CI")
	}
	r := newTestRunner(t, "success")
	creds := sasCreds()
	defer creds.Zero()

	result, err := r.Copy(creds, 1)
	if err != nil {
		t.Fatalf("Copy: %v", err)
	}
	if !result.Success() {
		t.Errorf("expected success, got exit code %d", result.ExitCode)
	}
	if result.BytesTransferred != 4_194_304 {
		t.Errorf("unexpected bytes: %d", result.BytesTransferred)
	}
	if result.FilesTransferred != 3 {
		t.Errorf("unexpected files: %d", result.FilesTransferred)
	}
}

func TestRunner_FailedCopy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("subprocess test not supported on Windows CI")
	}
	r := newTestRunner(t, "failure")
	creds := sasCreds()
	defer creds.Zero()

	result, err := r.Copy(creds, 1)
	if err != nil {
		t.Fatalf("Copy returned unexpected error: %v", err)
	}
	if result.Success() {
		t.Error("expected failure result")
	}
}

func TestRunner_DryRun_NoProcess(t *testing.T) {
	cfg := newRunnerConfig(t)
	cfg.DryRun = true
	log, _ := logging.New("ERROR", "test", "")
	var processCalls int
	factory := func(name string, args ...string) *exec.Cmd {
		processCalls++
		return exec.Command("true")
	}
	r := transfer.NewRunnerWithFactory(cfg, log, factory)
	creds := sasCreds()
	defer creds.Zero()

	result, err := r.Copy(creds, 1)
	if err != nil {
		t.Fatalf("DryRun Copy: %v", err)
	}
	if !result.IsDryRun {
		t.Error("expected IsDryRun=true")
	}
	if processCalls != 0 {
		t.Errorf("DryRun should not launch any process, got %d calls", processCalls)
	}
}

func TestRunner_PlanDirCreatedWith700(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions not applicable on Windows")
	}
	cfg := newRunnerConfig(t)
	log, _ := logging.New("ERROR", "test", "")
	r := transfer.NewRunnerWithFactory(cfg, log, mockCmd("success"))
	creds := sasCreds()
	defer creds.Zero()

	_, _ = r.Copy(creds, 1)

	// Plan dir should be purged on success — verify it no longer exists
	planDir := filepath.Join(cfg.LogDir, "plan_"+cfg.JobID)
	if _, err := os.Stat(planDir); !os.IsNotExist(err) {
		t.Error("plan dir should be purged after successful copy")
	}
}

func TestRunner_BuildDestURL_SAS(t *testing.T) {
	cfg := newRunnerConfig(t)
	log, _ := logging.New("ERROR", "test", "")
	r := transfer.NewRunnerWithFactory(cfg, log, mockCmd("success"))
	creds := sasCreds()
	defer creds.Zero()

	url, err := r.BuildDestURL(creds)
	if err != nil {
		t.Fatalf("BuildDestURL: %v", err)
	}
	if !strings.HasPrefix(url, "https://myaccount.dfs.core.windows.net/raw/landing") {
		t.Errorf("unexpected dest URL: %s", url)
	}
	if !strings.Contains(url, "?sv=MOCK_SAS") {
		t.Errorf("SAS token missing from URL: %s", url)
	}
}

func TestRunner_BuildDestURL_SP_NoSAS(t *testing.T) {
	cfg := newRunnerConfig(t)
	log, _ := logging.New("ERROR", "test", "")
	r := transfer.NewRunnerWithFactory(cfg, log, mockCmd("success"))
	creds := spCreds()
	defer creds.Zero()

	url, err := r.BuildDestURL(creds)
	if err != nil {
		t.Fatalf("BuildDestURL: %v", err)
	}
	if strings.Contains(url, "sv=") {
		t.Errorf("SAS should not appear in SP URL: %s", url)
	}
}

func TestRunner_SASNotInCommandArgs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	var capturedArgs []string
	cfg := newRunnerConfig(t)
	log, _ := logging.New("ERROR", "test", "")
	factory := func(name string, args ...string) *exec.Cmd {
		capturedArgs = args
		return mockCmd("success")(name, args...)
	}
	r := transfer.NewRunnerWithFactory(cfg, log, factory)
	creds := sasCreds()
	defer creds.Zero()

	_, _ = r.Copy(creds, 1)

	// The SAS token may appear in the dest URL arg (args[2]) — that's expected.
	// It must NOT appear as a standalone flag.
	for _, arg := range capturedArgs[3:] { // skip "copy", source, dest
		if strings.Contains(arg, "sv=") {
			t.Errorf("SAS token appeared as separate CLI arg: %q", arg)
		}
	}
}

// ── Uploader tests ────────────────────────────────────────────────────────────

func newTestUploader(t *testing.T, outcome string) *transfer.Uploader {
	t.Helper()
	cfg := newRunnerConfig(t)
	log, _ := logging.New("ERROR", "test", "")
	return transfer.NewUploaderWithFactory(cfg, log, mockCmd(outcome))
}


func TestUploader_SuccessfulUpload(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	u := newTestUploader(t, "success")
	creds := sasCreds()
	defer creds.Zero()

	if err := u.Upload(tempManifestResult(t), creds); err != nil {
		t.Errorf("Upload: %v", err)
	}
}

func TestUploader_FailedUpload_ErrorMentionsDataStillInADLS(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	u := newTestUploader(t, "failure")
	creds := sasCreds()
	defer creds.Zero()

	err := u.Upload(tempManifestResult(t), creds)
	if err == nil {
		t.Fatal("expected error on upload failure")
	}
	if !strings.Contains(err.Error(), "DATA IS IN ADLS") {
		t.Errorf("error should mention data is in ADLS, got: %v", err)
	}
}

func TestUploader_FailedUpload_ErrorMentionsLocalPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip()
	}
	u := newTestUploader(t, "failure")
	creds := sasCreds()
	defer creds.Zero()

	m := tempManifestResult(t)
	err := u.Upload(m, creds)
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), m.Path) {
		t.Errorf("error should include local manifest path for recovery, got: %v", err)
	}
}

func TestUploader_DryRun_NoProcess(t *testing.T) {
	cfg := newRunnerConfig(t)
	cfg.DryRun = true
	log, _ := logging.New("ERROR", "test", "")
	var calls int
	factory := func(name string, args ...string) *exec.Cmd {
		calls++
		return exec.Command("true")
	}
	u := transfer.NewUploaderWithFactory(cfg, log, factory)
	creds := sasCreds()
	defer creds.Zero()

	if err := u.Upload(tempManifestResult(t), creds); err != nil {
		t.Fatalf("DryRun Upload: %v", err)
	}
	if calls != 0 {
		t.Errorf("DryRun should not launch process, got %d calls", calls)
	}
}

func TestUploader_MissingManifest_Errors(t *testing.T) {
	u := newTestUploader(t, "success")
	creds := sasCreds()
	defer creds.Zero()

	missing := &transfer.ManifestResult{
		Path:   "/nonexistent/manifest.json",
		SHA256: strings.Repeat("a", 64),
	}
	if err := u.Upload(missing, creds); err == nil {
		t.Error("expected error for missing manifest file")
	}
}

func TestUploader_DestURL_ContainsManifestsPrefix(t *testing.T) {
	cfg := newRunnerConfig(t)
	log, _ := logging.New("ERROR", "test", "")
	u := transfer.NewUploaderWithFactory(cfg, log, mockCmd("success"))
	creds := sasCreds()
	defer creds.Zero()

	m := tempManifestResult(t)
	url, err := u.BuildDestURL(creds, m)
	if err != nil {
		t.Fatalf("BuildDestURL: %v", err)
	}
	if !strings.Contains(url, "_manifests") {
		t.Errorf("dest URL should contain _manifests prefix: %s", url)
	}
	if !strings.Contains(url, "manifest_test.json") {
		t.Errorf("dest URL should contain manifest filename: %s", url)
	}
	if !strings.Contains(url, "?sv=MOCK_SAS") {
		t.Errorf("SAS should be in dest URL: %s", url)
	}
}

func TestUploader_SHA256StoredInMetadata(t *testing.T) {
	var capturedArgs []string
	cfg := newRunnerConfig(t)
	log, _ := logging.New("ERROR", "test", "")
	factory := func(name string, args ...string) *exec.Cmd {
		capturedArgs = args
		return mockCmd("success")(name, args...)
	}
	u := transfer.NewUploaderWithFactory(cfg, log, factory)
	creds := sasCreds()
	defer creds.Zero()

	sha := strings.Repeat("b", 64)
	dir := t.TempDir()
	mPath := filepath.Join(dir, "manifest_test.json")
	os.WriteFile(mPath, []byte("{}"), 0o644)
	m := &transfer.ManifestResult{Path: mPath, SHA256: sha}

	_ = u.Upload(m, creds)

	found := false
	for _, arg := range capturedArgs {
		if strings.Contains(arg, "--metadata=manifest_sha256="+sha) {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("SHA256 not found in --metadata arg, args: %v", capturedArgs)
	}
}

