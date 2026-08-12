// cloudcopy — Multi-cloud data copy utility with HashiCorp Vault credentials
//
// A single static binary that copies data to Azure ADLS Gen2, Amazon S3,
// Google Cloud Storage, and S3-compatible stores (MinIO, Wasabi, Backblaze).
//
// No runtime dependencies. No JVM. No Python. Just run the binary.
//
//	cloudcopy --provider azure --bucket myaccount/raw --source /data ...
//	cloudcopy --provider aws   --bucket my-s3-bucket  --source /data ...
//	cloudcopy --provider gcs   --bucket my-gcs-bucket --source /data ...
//
// Copyright (c) 2024 xogtatech.com — https://xogtatech.com
// Licensed under the Apache License, Version 2.0
//
// Part of the xogtatech open source ecosystem.
// Source: https://github.com/xogtatech/cloudcopy
package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	// Register all providers and backends via init()
	_ "github.com/xogtatech/cloudcopy/internal/backend/azcopy"
	_ "github.com/xogtatech/cloudcopy/internal/backend/native"
	_ "github.com/xogtatech/cloudcopy/internal/backend/rclone"
	_ "github.com/xogtatech/cloudcopy/internal/provider/aws"
	_ "github.com/xogtatech/cloudcopy/internal/provider/azure"
	_ "github.com/xogtatech/cloudcopy/internal/provider/gcs"
	_ "github.com/xogtatech/cloudcopy/internal/provider/s3compat"

	"github.com/xogtatech/cloudcopy/internal/backend"
	"github.com/xogtatech/cloudcopy/internal/config"
	"github.com/xogtatech/cloudcopy/internal/logging"
	"github.com/xogtatech/cloudcopy/internal/provider"
	"github.com/xogtatech/cloudcopy/internal/transfer"
	"github.com/xogtatech/cloudcopy/internal/vault"
)

// version is set at build time via -ldflags="-X main.version=x.y.z"
var version = "dev"

// Exit codes
const (
	ExitOK            = 0
	ExitConfigError   = 1
	ExitVaultError    = 2
	ExitTransferError = 3
	ExitManifestError = 4
)

func main() {
	os.Exit(run())
}

func run() int {
	cfg := config.DefaultConfig()

	// String intermediaries for []byte flags
	var (
		vaultTokenStr    string
		vaultRoleIDStr   string
		vaultSecretIDStr string
		providerStr      string
		authMethodStr    string
		backendStr       string
		vaultAuthStr     string
	)

	root := &cobra.Command{
		Use:   "cloudcopy",
		Short: "Multi-cloud data copy with HashiCorp Vault credentials",
		Long: `cloudcopy — xogtatech open source — https://xogtatech.com

Copies data to Azure ADLS Gen2, Amazon S3, Google Cloud Storage, and
S3-compatible stores (MinIO, Wasabi, Backblaze B2).

Credentials are fetched from HashiCorp Vault at runtime. A JSON manifest
with per-file SHA-256 checksums is uploaded as the final act — the
downstream trigger signal.

Single static binary. No runtime dependencies. Zero JVM. Zero Python.

Providers:   azure | aws | gcs | s3compat
Backends:    azcopy (azure) | rclone (aws, gcs, s3compat)

Examples:
  # Azure ADLS Gen2
  cloudcopy --provider azure --bucket myaccount/raw --source /data \
    --vault-addr https://vault.internal:8200 \
    --vault-secret-path secret/data/cloudcopy/azure

  # Amazon S3
  cloudcopy --provider aws --bucket my-bucket --region us-east-1 \
    --source /data --vault-secret-path secret/data/cloudcopy/aws

  # MinIO (S3-compatible)
  cloudcopy --provider s3compat --bucket my-bucket \
    --endpoint https://minio.internal:9000 \
    --source /data --vault-secret-path secret/data/cloudcopy/minio

  # Google Cloud Storage
  cloudcopy --provider gcs --bucket my-gcs-bucket \
    --source /data --vault-secret-path secret/data/cloudcopy/gcs`,
		Version:      version,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Convert string flags to []byte
			if vaultTokenStr != ""    { cfg.VaultToken    = []byte(vaultTokenStr) }
			if vaultRoleIDStr != ""   { cfg.VaultRoleID   = []byte(vaultRoleIDStr) }
			if vaultSecretIDStr != "" { cfg.VaultSecretID = []byte(vaultSecretIDStr) }

			// Zero the string originals immediately
			zeroString(&vaultTokenStr)
			zeroString(&vaultRoleIDStr)
			zeroString(&vaultSecretIDStr)

			// Convert string enums
			if providerStr != ""   { cfg.Provider         = provider.Name(providerStr) }
			if authMethodStr != "" { cfg.AuthMethod        = provider.AuthMethod(authMethodStr) }
			if backendStr != ""    { cfg.Backend           = backend.Name(backendStr) }
			if vaultAuthStr != ""  { cfg.VaultAuthMethod   = config.VaultAuthMethod(vaultAuthStr) }

			cfg.ResolveBackend()
			os.Exit(runPipeline(cfg))
			return nil
		},
	}

	f := root.Flags()

	// ── Provider ────────────────────────────────────────────────────────────
	f.StringVar(&providerStr,   "provider",    "azure",
		"Cloud provider: azure | aws | gcs | s3compat")
	f.StringVar(&authMethodStr, "auth-method", "sas",
		"Credential type in Vault: sas | service_principal | access_key | iam_role | hmac | service_account")
	f.StringVar(&backendStr,    "backend",     "",
		"Transfer binary: azcopy | rclone (auto-selected by provider if empty)")
	f.StringVar(&cfg.BackendBin,"backend-bin", "",
		"Path to backend binary (default: azcopy or rclone on PATH)")

	// ── Destination ─────────────────────────────────────────────────────────
	f.StringVar(&cfg.Bucket,   "bucket",   "",  "Azure: <account>/<container> | Others: bucket name (required)")
	f.StringVar(&cfg.DestPath, "dest-path", "/", "Destination path within bucket")
	f.StringVar(&cfg.Region,   "region",   "",  "AWS/GCS region (e.g. us-east-1, eu-west-1)")
	f.StringVar(&cfg.Endpoint, "endpoint", "",  "S3-compat endpoint (e.g. https://minio.internal:9000)")
	f.StringVar(&cfg.Source,   "source",   "",  "Source: local path, HTTPS URL, or ABFSS URL (required)")

	// ── Vault connectivity ──────────────────────────────────────────────────
	f.StringVar(&cfg.VaultAddr,       "vault-addr",        cfg.VaultAddr,       "Vault server URL")
	f.StringVar(&cfg.VaultNamespace,  "vault-namespace",   "",                  "Vault namespace (Enterprise/HCP)")
	f.BoolVar  (&cfg.VaultSkipVerify, "vault-skip-verify", false,               "Skip TLS verify (dev only)")

	// ── Vault auth ──────────────────────────────────────────────────────────
	f.StringVar(&vaultAuthStr,       "vault-auth-method",   "approle",               "token | approle | kubernetes")
	f.StringVar(&vaultTokenStr,      "vault-token",         "",                      "Static Vault token")
	f.StringVar(&vaultRoleIDStr,     "vault-role-id",       "",                      "AppRole role ID")
	f.StringVar(&vaultSecretIDStr,   "vault-secret-id",     "",                      "AppRole secret ID")
	f.StringVar(&cfg.VaultApproleMount, "vault-approle-mount", cfg.VaultApproleMount,"AppRole mount")
	f.StringVar(&cfg.VaultK8sRole,   "vault-k8s-role",      "",                      "Kubernetes auth role")
	f.StringVar(&cfg.VaultK8sMount,  "vault-k8s-mount",     cfg.VaultK8sMount,       "Kubernetes mount")
	f.StringVar(&cfg.VaultK8sTokenPath,"vault-k8s-token-path",cfg.VaultK8sTokenPath, "K8s SA token path")
	f.StringVar(&cfg.VaultSecretPath,"vault-secret-path",   "",                      "KV v2 data path (required)")
	f.StringVar(&cfg.VaultSecretKeyPrefix,"vault-secret-key-prefix","",              "Field prefix in Vault secret")

	// ── Transfer ────────────────────────────────────────────────────────────
	f.BoolVar  (&cfg.Recursive,           "recursive",            cfg.Recursive,  "Copy recursively")
	f.StringVar(&cfg.Overwrite,           "overwrite",            cfg.Overwrite,  "true | false | ifSourceNewer | prompt")
	f.IntVar   (&cfg.BlockSizeMB,         "block-size-mb",        cfg.BlockSizeMB,"Block size MiB (1-100, azcopy only)")
	f.StringVar(&cfg.Concurrency,         "concurrency",          cfg.Concurrency,"Parallel transfers (AUTO)")
	f.IntVar   (&cfg.CapMbps,             "cap-mbps",             0,              "Bandwidth cap Mbps (0=uncapped)")
	f.StringVar(&cfg.BlobType,            "blob-type",            cfg.BlobType,   "Blob type (azcopy/Azure only)")
	f.StringVar(&cfg.Tier,                "tier",                 "",             "Storage tier (Azure: Hot|Cool|Archive)")
	f.StringVar(&cfg.ContentType,         "content-type",         "",             "MIME type override")
	f.BoolVar  (&cfg.PutMD5,             "put-md5",              cfg.PutMD5,     "Compute and store MD5")
	f.StringVar(&cfg.CheckMD5,           "check-md5",            cfg.CheckMD5,   "MD5 validation mode")
	f.StringVar(&cfg.IncludePattern,     "include-pattern",      "",             "Semicolon-separated include globs")
	f.StringVar(&cfg.ExcludePattern,     "exclude-pattern",      "",             "Semicolon-separated exclude globs")
	f.StringVar(&cfg.IncludeAfter,       "include-after",        "",             "Include files modified after ISO-8601")
	f.StringVar(&cfg.IncludeBefore,      "include-before",       "",             "Include files modified before ISO-8601")
	f.BoolVar  (&cfg.PreservePermissions,"preserve-permissions", false,          "Preserve POSIX ACLs (ADLS HNS only)")

	// ── Retry ───────────────────────────────────────────────────────────────
	f.IntVar  (&cfg.MaxRetries,    "max-retries",     cfg.MaxRetries,    "Retry attempts")
	f.Int64Var(&cfg.RetryDelaySec, "retry-delay-sec", cfg.RetryDelaySec, "Initial retry delay (doubles each attempt)")

	// ── Behaviour ───────────────────────────────────────────────────────────
	f.BoolVar  (&cfg.DryRun,         "dry-run",           false,       "Preview without transferring")
	f.BoolVar  (&cfg.UploadManifest, "upload-manifest",   true,        "Upload manifest as downstream trigger")
	f.BoolVar  (&cfg.DeleteOnSuccess,"delete-on-success", false,       "Delete source after successful transfer")
	f.BoolVar  (&cfg.SendWebhook,    "send-webhook",      false,       "POST manifest to webhook URL")
	f.StringVar(&cfg.WebhookURL,     "webhook-url",       "",          "Webhook endpoint")
	f.StringVar(&cfg.LogLevel,       "log-level",         cfg.LogLevel,"DEBUG | INFO | WARNING | ERROR | NONE")
	f.StringVar(&cfg.LogDir,         "log-dir",           cfg.LogDir,  "Log and manifest directory")
	f.StringVar(&cfg.JobID,          "job-id",            "",          "Job identifier (auto-generated if empty)")
	f.BoolVar  (&cfg.BypassVault,    "bypass-vault",      false,       "Skip Vault — read creds from env (dev only)")

	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return ExitConfigError
	}
	return ExitOK
}

// ── Pipeline ──────────────────────────────────────────────────────────────────

func runPipeline(cfg *config.Config) int {
	if cfg.JobID == "" {
		cfg.JobID = fmt.Sprintf("%s_%d",
			time.Now().UTC().Format("20060102_150405"), os.Getpid())
	}

	if err := os.MkdirAll(cfg.LogDir, 0o750); err != nil {
		fmt.Fprintf(os.Stderr, "cannot create log dir %s: %v\n", cfg.LogDir, err)
		return ExitConfigError
	}
	logPath := filepath.Join(cfg.LogDir, "cloudcopy-"+cfg.JobID+".log")
	log, err := logging.New(cfg.LogLevel, cfg.JobID, logPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot open log file: %v\n", err)
		return ExitConfigError
	}
	defer log.Close()

	log.Info("╔══════════════════════════════════════════╗")
	log.Info("║  cloudcopy — xogtatech.com  v%s", version)
	log.Info("╚══════════════════════════════════════════╝")
	log.Info("  provider=%s  backend=%s  job=%s",
		cfg.Provider, cfg.Backend, cfg.JobID)
	log.Info("  source=%s  bucket=%s  dest=%s",
		cfg.Source, cfg.Bucket, cfg.DestPath)

	// 1. Validate config
	if err := cfg.Validate(); err != nil {
		log.Error("Configuration error:\n%v", err)
		return ExitConfigError
	}

	// 2. Resolve and validate provider
	prov, err := provider.NewProvider(cfg.Provider)
	if err != nil {
		log.Error("Provider error: %v", err)
		return ExitConfigError
	}
	if err := prov.ValidateConfig(provider.ProviderConfig{
		Bucket:     cfg.Bucket,
		Region:     cfg.Region,
		Endpoint:   cfg.Endpoint,
		AuthMethod: cfg.AuthMethod,
	}); err != nil {
		log.Error("Provider configuration error: %v", err)
		return ExitConfigError
	}

	// 3. Validate and resolve backend
	be, err := backend.NewBackend(cfg.Backend, cfg.BackendBin)
	if err != nil {
		log.Error("Backend error: %v", err)
		return ExitConfigError
	}
	if err := be.Available(); err != nil {
		log.Error("%v", err)
		return ExitConfigError
	}
	if v, err := be.Version(); err == nil {
		log.Info("  %s version: %s", cfg.Backend, v)
	}

	// 4. Convert ABFSS source path (Azure only, no-op for others)
	converted, err := transfer.ConvertABFSS(cfg.Source)
	if err != nil {
		log.Error("Source path conversion failed: %v", err)
		return ExitConfigError
	}
	cfg.Source = converted

	// 5. Vault login + credential fetch
	var creds *provider.Credentials
	if cfg.BypassVault {
		log.Warn("--bypass-vault=true — reading credentials from environment (dev only)")
		creds = bypassVaultCreds(cfg)
	} else {
		vaultClient, err := vault.NewClient(cfg, log)
		if err != nil {
			log.Error("Vault client error: %v", err)
			return ExitVaultError
		}
		if err := vaultClient.Login(); err != nil {
			log.Error("Vault login failed: %v", err)
			return ExitVaultError
		}
		defer func() {
			cfg.ZeroCredentials()
			vaultClient.RevokeToken()
		}()

		secretData, err := vaultClient.FetchRawSecret()
		if err != nil {
			log.Error("Vault credential fetch failed: %v", err)
			return ExitVaultError
		}
		rawCreds, err := prov.BuildCredentials(secretData, cfg.AuthMethod, cfg.VaultSecretKeyPrefix)
		if err != nil {
			log.Error("Vault credential build failed: %v", err)
			return ExitVaultError
		}
		creds = rawCreds
	}
	defer creds.Zero()

	// 6. Compute source checksums BEFORE transfer
	log.Info("Computing source checksums...")
	summary, err := transfer.Compute(cfg.Source)
	if err != nil {
		log.Error("Checksum failed: %v", err)
		return ExitTransferError
	}
	if summary.HasChecksums() {
		log.Info("  files=%d totalBytes=%d", summary.FileCount, summary.TotalBytes)
	}

	// 7. Build destination URL
	destURL, err := prov.BuildDestURL(creds, cfg.Bucket, cfg.NormalisedDestPath())
	if err != nil {
		log.Error("Build dest URL failed: %v", err)
		return ExitTransferError
	}
	log.Info("  dest=%s", destURL.Safe)

	// 8. Copy with retry
	startTime   := time.Now()
	providerEnv := prov.Env(creds)

	// SDK-native backend: inject structured credentials + destination
	// components (external backends get these via env/URL instead).
	if tcs, ok := be.(backend.TransferContextSetter); ok {
		tcs.SetTransferContext(creds, cfg.Provider, cfg.Bucket, cfg.NormalisedDestPath(), cfg.Region)
	}
	policy      := transfer.NewRetryPolicy(cfg.MaxRetries, cfg.RetryDelaySec)
	opts        := cfg.CopyOptions()

	var copyResult *backend.CopyResult
	if err := policy.Execute(func(attempt int) error {
		log.Info("Transfer attempt %d/%d", attempt, cfg.MaxRetries+1)
		r, err := be.Copy(cfg.Source, destURL, opts, providerEnv, cfg.JobID,
			filepath.Join(cfg.LogDir, "plan_"+cfg.JobID))
		if err != nil {
			return err
		}
		if !r.Success() && !r.IsDryRun {
			return fmt.Errorf("backend exited with code %d", r.ExitCode)
		}
		copyResult = r
		return nil
	}); err != nil {
		log.Error("Transfer failed: %v", err)
		writeFailureManifest(cfg, log, summary)
		return ExitTransferError
	}

	elapsed := int64(time.Since(startTime).Seconds())
	log.Info("Transfer complete — files=%d bytes=%d elapsed=%ds",
		copyResult.FilesTransferred, copyResult.BytesTransferred, elapsed)

	// 9. Write manifest locally
	writer := transfer.NewWriter(cfg, log)
	manifestResult, err := writer.Write(
		transfer.StatusSuccess,
		copyResultToTransfer(copyResult),
		summary, elapsed)
	if err != nil {
		log.Error("Manifest write failed: %v", err)
		return ExitTransferError
	}

	// 10. Upload manifest to cloud storage — TRIGGER SIGNAL
	if cfg.UploadManifest {
		manifestKey := filepath.Base(manifestResult.Path)
		manifestURL, err := prov.BuildManifestURL(creds, cfg.Bucket, manifestKey)
		if err != nil {
			log.Error("Build manifest URL failed: %v", err)
			return ExitManifestError
		}

		log.Info("Uploading manifest trigger → %s", manifestURL.Safe)
		metadata := map[string]string{"manifest_sha256": manifestResult.SHA256}
		if err := be.CopyFile(manifestResult.Path, manifestURL, metadata, providerEnv); err != nil {
			log.Error("CRITICAL: manifest upload failed — data is in cloud but trigger NOT sent: %v", err)
			log.Error("Manual recovery: upload %s to %s", manifestResult.Path, manifestURL.Safe)
			return ExitManifestError
		}
		log.Info("Manifest uploaded — downstream trigger armed. sha256=...%s",
			manifestResult.ShortChecksum())
	}

	// 11. Optional: delete source
	if cfg.DeleteOnSuccess && !transfer.IsRemote(cfg.Source) {
		log.Warn("Deleting source: %s", cfg.Source)
		if err := os.RemoveAll(cfg.Source); err != nil {
			log.Warn("Delete source failed (non-fatal): %v", err)
		}
	}

	// 12. Webhook (after manifest confirmed)
	if cfg.SendWebhook && cfg.WebhookURL != "" {
		if err := sendWebhook(cfg.WebhookURL, manifestResult.Path); err != nil {
			log.Warn("Webhook failed (non-fatal): %v", err)
		}
	}

	log.Info("Done. ✓  provider=%s  job=%s", cfg.Provider, cfg.JobID)
	return ExitOK
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func writeFailureManifest(cfg *config.Config, log *logging.Logger,
	summary *transfer.ChecksumSummary) {
	w := transfer.NewWriter(cfg, log)
	empty := &transfer.CopyResult{ExitCode: -1}
	if _, err := w.Write(transfer.StatusFailed, empty, summary, 0); err != nil {
		log.Warn("Could not write failure manifest: %v", err)
	}
}

// copyResultToTransfer adapts backend.CopyResult to transfer.CopyResult.
func copyResultToTransfer(r *backend.CopyResult) *transfer.CopyResult {
	return &transfer.CopyResult{
		ExitCode:         r.ExitCode,
		BytesTransferred: r.BytesTransferred,
		FilesTransferred: r.FilesTransferred,
		FinalJobStatus:   r.FinalJobStatus,
		IsDryRun:         r.IsDryRun,
	}
}

// bypassVaultCreds builds credentials from environment variables for dev use.
func bypassVaultCreds(cfg *config.Config) *provider.Credentials {
	creds := &provider.Credentials{
		Provider: cfg.Provider,
		Auth:     cfg.AuthMethod,
		Endpoint: cfg.Endpoint,
	}
	switch cfg.Provider {
	case provider.Azure:
		if cfg.AuthMethod == provider.AuthAzureSAS {
			creds.SASToken = []byte(os.Getenv("SAS_TOKEN"))
		} else {
			creds.SPTenantID     = []byte(os.Getenv("SP_TENANT_ID"))
			creds.SPClientID     = []byte(os.Getenv("SP_CLIENT_ID"))
			creds.SPClientSecret = []byte(os.Getenv("SP_CLIENT_SECRET"))
		}
	case provider.AWS, provider.S3Compat:
		creds.AccessKeyID     = []byte(os.Getenv("AWS_ACCESS_KEY_ID"))
		creds.SecretAccessKey = []byte(os.Getenv("AWS_SECRET_ACCESS_KEY"))
		creds.SessionToken    = []byte(os.Getenv("AWS_SESSION_TOKEN"))
	case provider.GCS:
		if cfg.AuthMethod == provider.AuthGCSServiceAccount {
			creds.GCSServiceAccountJSON = []byte(os.Getenv("GOOGLE_SA_JSON"))
		} else {
			creds.GCSAccessKeyID     = []byte(os.Getenv("GCS_ACCESS_KEY_ID"))
			creds.GCSSecretAccessKey = []byte(os.Getenv("GCS_SECRET_ACCESS_KEY"))
		}
	}
	return creds
}

func sendWebhook(url, manifestPath string) error {
	data, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(url, "application/json",
		strings.NewReader(string(data)))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

func zeroString(s *string) {
	if s == nil {
		return
	}
	b := []byte(*s)
	for i := range b {
		b[i] = 0
	}
	*s = ""
}
