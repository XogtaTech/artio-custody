// Package azcopy implements the cloudcopy Backend for Microsoft azcopy.
// Used exclusively with the Azure provider for maximum ADLS Gen2 throughput.
//
// Copyright (c) 2024 xogtatech.com — https://xogtatech.com
// Licensed under the Apache License, Version 2.0
package azcopy

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/xogtatech/cloudcopy/internal/backend"
	"github.com/xogtatech/cloudcopy/internal/provider"
)

func init() {
	backend.Register(backend.AzCopy, func(binPath string) backend.Backend {
		return &AzCopyBackend{binPath: binPath, cmdFactory: exec.Command}
	})
}

// AzCopyBackend wraps the azcopy binary.
type AzCopyBackend struct {
	binPath    string
	cmdFactory func(string, ...string) *exec.Cmd
}

// NewBackendWithFactory creates a backend with an injectable command factory (testing).
func NewBackendWithFactory(binPath string, factory func(string, ...string) *exec.Cmd) *AzCopyBackend {
	return &AzCopyBackend{binPath: binPath, cmdFactory: factory}
}

func (b *AzCopyBackend) Name() backend.Name { return backend.AzCopy }

func (b *AzCopyBackend) Available() error {
	_, err := exec.LookPath(b.binPath)
	if err != nil {
		return fmt.Errorf("azcopy not found at %q — install from https://aka.ms/downloadazcopy-v10",
			b.binPath)
	}
	return nil
}

func (b *AzCopyBackend) Version() (string, error) {
	out, err := b.cmdFactory(b.binPath, "--version").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// Copy executes azcopy copy with full options.
func (b *AzCopyBackend) Copy(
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
	env := b.buildEnv(extraEnv, planDir)

	cmd := b.cmdFactory(b.binPath, args...)
	cmd.Env = env

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("azcopy stdout pipe: %w", err)
	}
	cmd.Stderr = cmd.Stdout

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start azcopy: %w", err)
	}

	// Zero any secrets from env immediately after process starts
	zeroEnvSecrets(cmd.Env)

	result := &backend.CopyResult{}
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		parseEndOfJob(scanner.Text(), result)
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()

	select {
	case err := <-done:
		if err != nil {
			result.ExitCode = cmd.ProcessState.ExitCode()
		}
	case <-time.After(8 * time.Hour):
		_ = cmd.Process.Kill()
		return nil, fmt.Errorf("azcopy timed out after 8 hours")
	}

	return result, nil
}

// CopyFile copies a single file (used for manifest upload).
func (b *AzCopyBackend) CopyFile(
	src string,
	dest *provider.DestURL,
	metadata map[string]string,
	extraEnv []string,
) error {
	args := []string{
		"copy", src, dest.Full,
		"--overwrite=true",
		"--content-type=application/json",
		"--put-md5",
		"--log-level=ERROR",
		"--output-type=json",
	}
	for k, v := range metadata {
		args = append(args, fmt.Sprintf("--metadata=%s=%s", k, v))
	}

	cmd := b.cmdFactory(b.binPath, args...)
	cmd.Env = b.buildEnv(extraEnv, "")

	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("azcopy manifest upload failed (exit %d): %s",
			cmd.ProcessState.ExitCode(), string(out))
	}
	return nil
}

func (b *AzCopyBackend) buildArgs(source, destURL string, opts *provider.CopyOptions) []string {
	args := []string{
		"copy", source, destURL,
		"--output-type=json",
		"--log-level=" + opts.LogLevel,
		"--overwrite=" + opts.Overwrite,
		fmt.Sprintf("--block-size-mb=%d", opts.BlockSizeMB),
		"--check-md5=" + opts.CheckMD5,
	}
	if opts.Recursive {
		args = append(args, "--recursive")
	}
	if opts.PutMD5 {
		args = append(args, "--put-md5")
	}
	if opts.Concurrency != "AUTO" {
		args = append(args, "--concurrency-value="+opts.Concurrency)
	}
	if opts.CapMbps > 0 {
		args = append(args, fmt.Sprintf("--cap-mbps=%d", opts.CapMbps))
	}
	if opts.BlobType != "" && opts.BlobType != "Detect" {
		args = append(args, "--blob-type="+opts.BlobType)
	}
	if opts.Tier != "" {
		args = append(args, "--block-blob-tier="+opts.Tier)
	}
	if opts.ContentType != "" {
		args = append(args, "--content-type="+opts.ContentType)
	}
	if opts.IncludePattern != "" {
		args = append(args, "--include-pattern="+opts.IncludePattern)
	}
	if opts.ExcludePattern != "" {
		args = append(args, "--exclude-pattern="+opts.ExcludePattern)
	}
	if opts.IncludeAfter != "" {
		args = append(args, "--include-after="+opts.IncludeAfter)
	}
	if opts.IncludeBefore != "" {
		args = append(args, "--include-before="+opts.IncludeBefore)
	}
	if opts.PreservePermissions {
		args = append(args, "--preserve-permissions=true")
	}
	return args
}

func (b *AzCopyBackend) buildEnv(extra []string, planDir string) []string {
	env := []string{
		"HOME=" + os.Getenv("HOME"),
		"LANG=en_US.UTF-8",
	}
	if p := os.Getenv("PATH"); p != "" {
		env = append(env, "PATH="+p)
	}
	if planDir != "" {
		env = append(env, "AZCOPY_LOG_LOCATION="+planDir)
	}
	return append(env, extra...)
}

// zeroEnvSecrets overwrites sensitive env values after process start.
func zeroEnvSecrets(env []string) {
	for i, e := range env {
		if strings.HasPrefix(e, "AZCOPY_SPA_CLIENT_SECRET=") {
			env[i] = "AZCOPY_SPA_CLIENT_SECRET="
		}
	}
}

// parseEndOfJob extracts transfer stats from azcopy JSON output.
type azEndOfJob struct {
	BytesOverWire      int64  `json:"BytesOverWire"`
	TransfersCompleted int64  `json:"TransfersCompleted"`
	FinalJobStatus     string `json:"FinalJobStatus"`
}

func parseEndOfJob(line string, result *backend.CopyResult) {
	if !strings.Contains(line, `"EndOfJob"`) {
		return
	}
	var outer struct {
		MessageContent string `json:"MessageContent"`
	}
	if err := json.Unmarshal([]byte(line), &outer); err != nil {
		return
	}
	var inner azEndOfJob
	if err := json.Unmarshal([]byte(outer.MessageContent), &inner); err != nil {
		return
	}
	result.BytesTransferred = inner.BytesOverWire
	result.FilesTransferred = inner.TransfersCompleted
	result.FinalJobStatus   = inner.FinalJobStatus
}
