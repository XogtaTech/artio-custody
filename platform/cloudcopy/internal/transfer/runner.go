package transfer

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/xogtatech/cloudcopy/internal/config"
	"github.com/xogtatech/cloudcopy/internal/logging"
	"github.com/xogtatech/cloudcopy/internal/vault"
)

// CopyResult holds the outcome of a single azcopy invocation.
type CopyResult struct {
	ExitCode         int
	BytesTransferred int64
	FilesTransferred int64
	FinalJobStatus   string
	IsDryRun         bool
}

// Success returns true if azcopy exited with code 0.
func (r *CopyResult) Success() bool { return r.ExitCode == 0 }

// EmptyCopyResult is used when writing a failure manifest.
func EmptyCopyResult() *CopyResult { return &CopyResult{ExitCode: -1} }

// Runner executes azcopy as a subprocess.
type Runner struct {
	cfg *config.Config
	log *logging.Logger
	// cmdFactory allows injection in tests
	cmdFactory func(name string, args ...string) *exec.Cmd
}

// NewRunner creates a Runner with the real exec.Command factory.
func NewRunner(cfg *config.Config, log *logging.Logger) *Runner {
	return &Runner{cfg: cfg, log: log, cmdFactory: exec.Command}
}

// NewRunnerWithFactory creates a Runner with an injected command factory (testing).
func NewRunnerWithFactory(cfg *config.Config, log *logging.Logger,
	factory func(string, ...string) *exec.Cmd) *Runner {
	return &Runner{cfg: cfg, log: log, cmdFactory: factory}
}

// BuildDestURL is exported for testing.
func (r *Runner) BuildDestURL(creds *vault.Credentials) (string, error) {
	return r.buildDestURL(creds)
}

// Copy executes one azcopy copy invocation.
func (r *Runner) Copy(creds *vault.Credentials, attempt int) (*CopyResult, error) {
	planDir, err := r.createPlanDir()
	if err != nil {
		return nil, err
	}

	if r.cfg.DryRun {
		r.log.Info("[DRY RUN] Would execute %s copy %s → %s/%s",
			r.cfg.BackendBin, r.cfg.Source, r.cfg.Bucket, r.cfg.NormalisedDestPath())
		return &CopyResult{IsDryRun: true}, nil
	}

	destURL, err := r.buildDestURL(creds)
	if err != nil {
		return nil, err
	}

	args := r.buildArgs(destURL)
	env  := r.buildEnv(creds)

	r.log.Info("azcopy attempt %d — source=%s", attempt, r.cfg.Source)

	cmd := r.cmdFactory(r.cfg.BackendBin, args...)
	cmd.Env = env
	cmd.Env = append(cmd.Env, "AZCOPY_LOG_LOCATION="+planDir)

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("stdout pipe: %w", err)
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start azcopy: %w", err)
	}

	// Zero SP secret from env immediately after process starts
	for i, e := range cmd.Env {
		if strings.HasPrefix(e, "AZCOPY_SPA_CLIENT_SECRET=") {
			cmd.Env[i] = "AZCOPY_SPA_CLIENT_SECRET="
		}
	}

	result := &CopyResult{}
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := scanner.Text()
		r.log.Debug("azcopy: %s", line)
		parseAzCopyJSON(line, result)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	select {
	case err := <-done:
		if err != nil {
			result.ExitCode = cmd.ProcessState.ExitCode()
		} else {
			result.ExitCode = 0
		}
	case <-time.After(8 * time.Hour):
		_ = cmd.Process.Kill()
		return nil, fmt.Errorf("azcopy timed out after 8 hours")
	}

	r.log.Info("azcopy exited — code=%d files=%d bytes=%d",
		result.ExitCode, result.FilesTransferred, result.BytesTransferred)

	if result.Success() {
		r.purgePlanDir(planDir)
	}
	return result, nil
}

// ── URL and command building ───────────────────────────────────────────────────

func (r *Runner) buildDestURL(creds *vault.Credentials) (string, error) {
	path := r.cfg.NormalisedDestPath()
	// Bucket format for Azure: "account/container"
	parts := strings.SplitN(r.cfg.Bucket, "/", 2)
	var base string
	if len(parts) == 2 {
		base = fmt.Sprintf("https://%s.dfs.core.windows.net/%s", parts[0], parts[1])
	} else {
		base = fmt.Sprintf("https://%s.dfs.core.windows.net", r.cfg.Bucket)
	}
	if path != "" {
		base += "/" + path
	}
	if creds.Type == vault.CredSAS {
		sas, err := creds.SASTokenString()
		if err != nil {
			return "", err
		}
		return base + sas, nil
	}
	return base, nil
}

func (r *Runner) buildArgs(destURL string) []string {
	args := []string{"copy", r.cfg.Source, destURL,
		"--output-type=json",
		"--log-level=" + r.cfg.LogLevel,
		"--overwrite=" + r.cfg.Overwrite,
		fmt.Sprintf("--block-size-mb=%d", r.cfg.BlockSizeMB),
		"--check-md5=" + r.cfg.CheckMD5,
	}
	if r.cfg.Recursive { args = append(args, "--recursive") }
	if r.cfg.PutMD5    { args = append(args, "--put-md5") }

	if r.cfg.Concurrency != "AUTO" {
		args = append(args, "--concurrency-value="+r.cfg.Concurrency)
	}
	if r.cfg.CapMbps > 0 {
		args = append(args, fmt.Sprintf("--cap-mbps=%d", r.cfg.CapMbps))
	}
	if r.cfg.BlobType != "Detect" {
		args = append(args, "--blob-type="+r.cfg.BlobType)
	}
	if r.cfg.Tier != "" {
		args = append(args, "--block-blob-tier="+r.cfg.Tier)
	}
	if r.cfg.ContentType != "" {
		args = append(args, "--content-type="+r.cfg.ContentType)
	}
	if r.cfg.IncludePattern != "" {
		args = append(args, "--include-pattern="+r.cfg.IncludePattern)
	}
	if r.cfg.ExcludePattern != "" {
		args = append(args, "--exclude-pattern="+r.cfg.ExcludePattern)
	}
	if r.cfg.IncludeAfter != "" {
		args = append(args, "--include-after="+r.cfg.IncludeAfter)
	}
	if r.cfg.IncludeBefore != "" {
		args = append(args, "--include-before="+r.cfg.IncludeBefore)
	}
	if r.cfg.PreservePermissions {
		args = append(args, "--preserve-permissions=true")
	}
	return args
}

func (r *Runner) buildEnv(creds *vault.Credentials) []string {
	return minimalEnv(creds)
}

// ── Plan directory ─────────────────────────────────────────────────────────────

func (r *Runner) createPlanDir() (string, error) {
	dir := filepath.Join(r.cfg.LogDir, "plan_"+r.cfg.JobID)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("create plan dir %s: %w", dir, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o700); err != nil {
			r.log.Warn("Could not set plan dir permissions: %v", err)
		}
	}
	return dir, nil
}

func (r *Runner) purgePlanDir(dir string) {
	if err := os.RemoveAll(dir); err != nil {
		r.log.Warn("Failed to purge plan dir %s: %v", dir, err)
	} else {
		r.log.Info("Plan directory purged: %s", dir)
	}
}

// ── azcopy JSON output parsing ────────────────────────────────────────────────

type azCopyEndOfJob struct {
	BytesOverWire      int64  `json:"BytesOverWire"`
	TransfersCompleted int64  `json:"TransfersCompleted"`
	FinalJobStatus     string `json:"FinalJobStatus"`
}

func parseAzCopyJSON(line string, result *CopyResult) {
	if !strings.Contains(line, `"EndOfJob"`) {
		return
	}
	// azcopy emits: {"MessageType":"EndOfJob","MessageContent":"<escaped json>"}
	var outer struct {
		MessageContent string `json:"MessageContent"`
	}
	if err := json.Unmarshal([]byte(line), &outer); err != nil {
		return
	}
	var inner azCopyEndOfJob
	if err := json.Unmarshal([]byte(outer.MessageContent), &inner); err != nil {
		return
	}
	result.BytesTransferred = inner.BytesOverWire
	result.FilesTransferred = inner.TransfersCompleted
	result.FinalJobStatus   = inner.FinalJobStatus
}
