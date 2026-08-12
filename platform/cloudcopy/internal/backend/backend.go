// Package backend defines the transfer binary abstraction for cloudcopy.
//
// Each backend wraps a specific transfer binary (azcopy, rclone) and
// translates generic CopyOptions into binary-specific CLI arguments.
//
// Copyright (c) 2024 xogtatech.com — https://xogtatech.com
// Licensed under the Apache License, Version 2.0
package backend

import (
	"fmt"
	"os/exec"
	"runtime"

	"github.com/xogtatech/cloudcopy/internal/provider"
)

// Name identifies a transfer backend binary.
type Name string

const (
	AzCopy Name = "azcopy" // Azure-optimised — azure provider only
	RClone Name = "rclone" // Universal — all providers
	Native Name = "native" // Universal — cloud SDKs compiled in, no external binary (the only option on AIX)
)

// CopyResult holds the outcome of a single backend invocation.
type CopyResult struct {
	ExitCode         int
	BytesTransferred int64
	FilesTransferred int64
	FinalJobStatus   string
	IsDryRun         bool
}

// Success returns true if the backend exited cleanly.
func (r *CopyResult) Success() bool { return r.ExitCode == 0 }

// EmptyResult is used when writing a failure manifest with no transfer data.
func EmptyResult() *CopyResult { return &CopyResult{ExitCode: -1} }

// Backend is the interface every transfer binary wrapper must implement.
type Backend interface {
	// Name returns the backend identifier.
	Name() Name

	// Copy executes the transfer and returns the result.
	Copy(
		source string,
		dest *provider.DestURL,
		opts *provider.CopyOptions,
		extraEnv []string,
		jobID string,
		planDir string,
	) (*CopyResult, error)

	// CopyFile copies a single file (used for manifest upload).
	CopyFile(
		src string,
		dest *provider.DestURL,
		metadata map[string]string,
		extraEnv []string,
	) error

	// Version returns the backend binary version string.
	Version() (string, error)

	// Available returns nil if the binary is on PATH.
	Available() error
}

// registry maps backend names to constructor functions.
var registry = map[Name]func(binPath string) Backend{}

// Register is called by backend sub-packages to self-register.
func Register(name Name, factory func(binPath string) Backend) {
	registry[name] = factory
}

// NewBackendWithFactory creates a backend with an injectable command factory.
// Used in tests to avoid launching real subprocesses.
// Each backend sub-package must expose a package-level NewBackendWithFactory.
type FactoryFunc func(name string, args ...string) *exec.Cmd

// NewBackend returns the Backend for the given name.
func NewBackend(name Name, binPath string) (Backend, error) {
	f, ok := registry[name]
	if !ok {
		return nil, fmt.Errorf(
			"unknown backend %q — supported: azcopy, rclone, native", name)
	}
	return f(binPath), nil
}

// DefaultBackend returns the recommended backend for a given provider.
// On AIX the external binaries (azcopy, rclone) do not exist, so the
// SDK-native backend is the only choice. Elsewhere azcopy is preferred for
// Azure (job resume, tuned throughput) and rclone for the rest.
func DefaultBackend(prov provider.Name) Name {
	if runtime.GOOS == "aix" {
		return Native
	}
	if prov == provider.Azure {
		return AzCopy
	}
	return RClone
}

// TransferContextSetter is an OPTIONAL interface. External backends consume
// credentials via env vars and URL-embedded auth; an SDK-native backend
// needs the structured credentials and destination components instead. The
// caller injects them after construction when the backend supports it —
// the registry signature and the existing backends are untouched.
type TransferContextSetter interface {
	SetTransferContext(creds *provider.Credentials, prov provider.Name, bucket, destPath, region string)
}
