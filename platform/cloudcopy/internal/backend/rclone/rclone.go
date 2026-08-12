// Package rclone implements the cloudcopy Backend for rclone.
// Used for AWS S3, Google Cloud Storage, and S3-compatible stores.
//
// rclone is a single static binary that speaks all cloud storage APIs.
// Install: https://rclone.org/install/ (or ship alongside cloudcopy)
//
// Copyright (c) 2024 xogtatech.com — https://xogtatech.com
// Licensed under the Apache License, Version 2.0
package rclone

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/xogtatech/cloudcopy/internal/backend"
	"github.com/xogtatech/cloudcopy/internal/provider"
)

func init() {
	backend.Register(backend.RClone, func(binPath string) backend.Backend {
		return &RCloneBackend{binPath: binPath, cmdFactory: exec.Command}
	})
}

// RCloneBackend wraps the rclone binary.
type RCloneBackend struct {
	binPath    string
	cmdFactory func(string, ...string) *exec.Cmd
}

// NewBackendWithFactory creates a backend with an injectable command factory (testing).
func NewBackendWithFactory(binPath string, factory func(string, ...string) *exec.Cmd) *RCloneBackend {
	return &RCloneBackend{binPath: binPath, cmdFactory: factory}
}

func (b *RCloneBackend) Name() backend.Name { return backend.RClone }

func (b *RCloneBackend) Available() error {
	_, err := exec.LookPath(b.binPath)
	if err != nil {
		return fmt.Errorf(
			"rclone not found at %q — install from https://rclone.org/install/",
			b.binPath)
	}
	return nil
}

func (b *RCloneBackend) Version() (string, error) {
	out, err := b.cmdFactory(b.binPath, "version", "--check=false").Output()
	if err != nil {
		return "", err
	}
	// rclone version output: "rclone v1.67.0\n- os/version: ..."
	line := strings.SplitN(string(out), "\n", 2)[0]
	return strings.TrimSpace(line), nil
}

// Copy executes rclone copy with full options.
func (b *RCloneBackend) Copy(
	source string,
	dest *provider.DestURL,
	opts *provider.CopyOptions,
	extraEnv []string,
	jobID string,
	planDir string,
) (*backend.CopyResult, error) {
	if opts.DryRun {
		return &backend.CopyResult{IsDryRun: true}, nil
	}

	args := b.buildArgs(source, dest.Full, opts)
	env := b.buildEnv(extraEnv)

	cmd := b.cmdFactory(b.binPath, args...)
	cmd.Env = env

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("rclone stdout pipe: %w", err)
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start rclone: %w", err)
	}

	zeroEnvSecrets(cmd.Env)

	result := &backend.CopyResult{}
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := scanner.Text()
		parseRCloneStats(line, result)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	select {
	case err := <-done:
		if err != nil {
			result.ExitCode = cmd.ProcessState.ExitCode()
		} else {
			result.ExitCode = 0
			result.FinalJobStatus = "Completed"
		}
	case <-time.After(8 * time.Hour):
		_ = cmd.Process.Kill()
		return nil, fmt.Errorf("rclone timed out after 8 hours")
	}

	return result, nil
}

// CopyFile copies a single file — used for manifest upload.
func (b *RCloneBackend) CopyFile(
	src string,
	dest *provider.DestURL,
	metadata map[string]string,
	extraEnv []string,
) error {
	// rclone copyto copies a single file to an exact destination path
	args := []string{
		"copyto", src, dest.Full,
		"--no-traverse",
		"--checksum",
	}
	// rclone supports metadata via --metadata-set KEY=VALUE (rclone 1.62+)
	for k, v := range metadata {
		args = append(args, "--metadata-set", k+"="+v)
	}

	cmd := b.cmdFactory(b.binPath, args...)
	cmd.Env = b.buildEnv(extraEnv)

	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("rclone manifest upload failed: %s", string(out))
	}
	return nil
}

// buildArgs translates CopyOptions to rclone CLI flags.
func (b *RCloneBackend) buildArgs(source, destURL string, opts *provider.CopyOptions) []string {
	// rclone copy <source> <dest> [flags]
	// For recursive, rclone copies directory contents by default
	// --no-traverse skips listing destination for small transfers
	args := []string{"copy", source, destURL}

	// rclone verbosity: -q (quiet), default, -v, -vv
	switch strings.ToUpper(opts.LogLevel) {
	case "DEBUG":
		args = append(args, "--log-level=DEBUG")
	case "WARNING", "ERROR":
		args = append(args, "--log-level=ERROR")
	default:
		args = append(args, "--log-level=INFO")
	}

	// Progress stats in JSON format for parsing
	args = append(args, "--use-json-log", "--stats=10s", "--stats-one-line")

	// Overwrite control
	switch opts.Overwrite {
	case "false":
		args = append(args, "--ignore-existing")
	case "ifSourceNewer":
		args = append(args, "--update") // skip if dest is newer
	// "true" and "prompt" — rclone overwrites by default
	}

	// Concurrency
	if opts.Concurrency != "AUTO" {
		if n, err := strconv.Atoi(opts.Concurrency); err == nil {
			args = append(args, fmt.Sprintf("--transfers=%d", n))
		}
	}

	// Bandwidth cap
	if opts.CapMbps > 0 {
		// rclone uses bytes/s: 1 Mbps = 125000 bytes/s
		bps := opts.CapMbps * 125_000
		args = append(args, fmt.Sprintf("--bwlimit=%dB", bps))
	}

	// Checksum
	if opts.PutMD5 || opts.CheckMD5 != "" {
		args = append(args, "--checksum")
	}

	// Include/exclude patterns
	if opts.IncludePattern != "" {
		// rclone uses --include, semicolons separate patterns
		for _, pat := range strings.Split(opts.IncludePattern, ";") {
			if p := strings.TrimSpace(pat); p != "" {
				args = append(args, "--include="+p)
			}
		}
	}
	if opts.ExcludePattern != "" {
		for _, pat := range strings.Split(opts.ExcludePattern, ";") {
			if p := strings.TrimSpace(pat); p != "" {
				args = append(args, "--exclude="+p)
			}
		}
	}

	// Time filters
	if opts.IncludeAfter != "" {
		args = append(args, "--min-age="+opts.IncludeAfter)
	}
	if opts.IncludeBefore != "" {
		args = append(args, "--max-age="+opts.IncludeBefore)
	}

	return args
}

func (b *RCloneBackend) buildEnv(extra []string) []string {
	env := []string{
		"HOME=" + os.Getenv("HOME"),
		"LANG=en_US.UTF-8",
		// Disable rclone config file — all config via env vars
		"RCLONE_CONFIG=/dev/null",
	}
	if p := os.Getenv("PATH"); p != "" {
		env = append(env, "PATH="+p)
	}
	return append(env, extra...)
}

func zeroEnvSecrets(env []string) {
	sensitiveKeys := []string{
		"AWS_SECRET_ACCESS_KEY=",
		"AWS_SESSION_TOKEN=",
		"RCLONE_GCS_SECRET_ACCESS_KEY=",
		"GOOGLE_APPLICATION_CREDENTIALS=", // path, not secret — but zero anyway
	}
	for i, e := range env {
		for _, key := range sensitiveKeys {
			if strings.HasPrefix(e, key) {
				env[i] = key
			}
		}
	}
}

// rcloneStats parses rclone JSON log output for transfer stats.
type rcloneStats struct {
	Level string `json:"level"`
	Msg   string `json:"msg"`
	Stats struct {
		Bytes       int64 `json:"bytes"`
		Transfers   int64 `json:"transfers"`
		Errors      int64 `json:"errors"`
	} `json:"stats"`
}

func parseRCloneStats(line string, result *backend.CopyResult) {
	if !strings.Contains(line, `"stats"`) {
		return
	}
	var s rcloneStats
	if err := json.Unmarshal([]byte(line), &s); err != nil {
		return
	}
	// Keep the latest stats — final line has the complete totals
	if s.Stats.Bytes > 0 {
		result.BytesTransferred = s.Stats.Bytes
	}
	if s.Stats.Transfers > 0 {
		result.FilesTransferred = s.Stats.Transfers
	}
}
