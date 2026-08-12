package transfer

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/xogtatech/cloudcopy/internal/config"
	"github.com/xogtatech/cloudcopy/internal/logging"
	"github.com/xogtatech/cloudcopy/internal/vault"
)

const (
	manifestsPrefix       = "_manifests"
	manifestUploadRetries = 3
	manifestRetryDelaySec = 5
)

// Uploader uploads the manifest JSON to ADLS as the final pipeline step.
// Its presence in ADLS/_manifests/ is the downstream trigger.
type Uploader struct {
	cfg        *config.Config
	log        *logging.Logger
	cmdFactory func(name string, args ...string) *exec.Cmd
}

// NewUploader creates a manifest Uploader.
func NewUploader(cfg *config.Config, log *logging.Logger) *Uploader {
	return &Uploader{cfg: cfg, log: log, cmdFactory: exec.Command}
}

// NewUploaderWithFactory creates an Uploader with an injected command factory (testing).
func NewUploaderWithFactory(cfg *config.Config, log *logging.Logger,
	factory func(string, ...string) *exec.Cmd) *Uploader {
	return &Uploader{cfg: cfg, log: log, cmdFactory: factory}
}

// Upload copies the manifest to ADLS/_manifests/ with its own retry budget.
func (u *Uploader) Upload(result *ManifestResult, creds *vault.Credentials) error {
	if u.cfg.DryRun {
		u.log.Info("[DRY RUN] Would upload manifest → %s/%s",
			manifestsPrefix, manifestBaseName(result.Path))
		return nil
	}

	destURL, err := u.buildDestURL(creds, result)
	if err != nil {
		return fmt.Errorf("build manifest dest URL: %w", err)
	}

	if _, err := os.Stat(result.Path); err != nil {
		return fmt.Errorf("manifest file not found at %s: %w", result.Path, err)
	}

	u.log.Info("Uploading manifest as trigger signal → %s/%s",
		manifestsPrefix, manifestBaseName(result.Path))
	u.log.Info("Manifest SHA-256: %s", result.SHA256)

	policy := &RetryPolicy{
		maxAttempts: manifestUploadRetries,
		initialWait: time.Duration(manifestRetryDelaySec) * time.Second,
		sleep:       time.Sleep,
	}

	if err := policy.Execute(func(attempt int) error {
		return u.executeUpload(result, destURL, creds)
	}); err != nil {
		return fmt.Errorf(
			"manifest upload failed after %d attempts — "+
				"DATA IS IN ADLS but downstream trigger was NOT sent. "+
				"Manual recovery: upload %s to %s/%s. Cause: %w",
			manifestUploadRetries, result.Path,
			manifestsPrefix, manifestBaseName(result.Path), err)
	}

	u.log.Info("Manifest uploaded — downstream trigger armed. sha256=...%s",
		result.ShortChecksum())
	return nil
}

func (u *Uploader) executeUpload(
	result *ManifestResult,
	destURL string,
	creds *vault.Credentials,
) error {
	args := []string{
		"copy", result.Path, destURL,
		"--overwrite=true",
		"--content-type=application/json",
		fmt.Sprintf("--metadata=manifest_sha256=%s", result.SHA256),
		"--put-md5",
		"--log-level=ERROR",
		"--output-type=json",
	}

	env := buildMinimalEnv(creds)
	cmd := u.cmdFactory(u.cfg.BackendBin, args...)
	cmd.Env = env

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("stdout pipe: %w", err)
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start azcopy: %w", err)
	}

	for i, e := range cmd.Env {
		if strings.HasPrefix(e, "AZCOPY_SPA_CLIENT_SECRET=") {
			cmd.Env[i] = "AZCOPY_SPA_CLIENT_SECRET="
		}
	}

	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		u.log.Debug("azcopy[manifest]: %s", scanner.Text())
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("azcopy exit code %d", cmd.ProcessState.ExitCode())
		}
		return nil
	case <-time.After(5 * time.Minute):
		_ = cmd.Process.Kill()
		return fmt.Errorf("manifest upload timed out")
	}
}

// BuildDestURL is exported for testing.
func (u *Uploader) BuildDestURL(creds *vault.Credentials, result *ManifestResult) (string, error) {
	return u.buildDestURL(creds, result)
}

func (u *Uploader) buildDestURL(creds *vault.Credentials, result *ManifestResult) (string, error) {
	// Bucket format for Azure: "account/container"
	parts := strings.SplitN(u.cfg.Bucket, "/", 2)
	var base string
	if len(parts) == 2 {
		base = fmt.Sprintf("https://%s.dfs.core.windows.net/%s/%s/%s",
			parts[0], parts[1], manifestsPrefix, manifestBaseName(result.Path))
	} else {
		base = fmt.Sprintf("https://%s.dfs.core.windows.net/%s/%s",
			u.cfg.Bucket, manifestsPrefix, manifestBaseName(result.Path))
	}
	if creds.Type == vault.CredSAS {
		sas, err := creds.SASTokenString()
		if err != nil {
			return "", err
		}
		base += sas
	}
	return base, nil
}

func manifestBaseName(path string) string {
	parts := strings.Split(strings.ReplaceAll(path, "\\", "/"), "/")
	return parts[len(parts)-1]
}

// buildMinimalEnv delegates to the shared helper in env.go.
func buildMinimalEnv(creds *vault.Credentials) []string {
	return minimalEnv(creds)
}
