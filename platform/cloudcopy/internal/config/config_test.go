package config_test

import (
	"strings"
	"testing"

	"github.com/xogtatech/cloudcopy/internal/backend"
	"github.com/xogtatech/cloudcopy/internal/config"
	"github.com/xogtatech/cloudcopy/internal/provider"
)

func validAzureConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.Provider        = provider.Azure
	cfg.AuthMethod      = provider.AuthAzureSAS
	cfg.Bucket          = "myaccount/raw"
	cfg.Source          = "/data/exports"
	cfg.VaultSecretPath = "secret/data/cloudcopy/azure"
	cfg.VaultToken      = []byte("hvs.test")
	cfg.VaultAuthMethod = config.VaultAuthToken
	return cfg
}

func validAWSConfig() *config.Config {
	cfg := config.DefaultConfig()
	cfg.Provider        = provider.AWS
	cfg.AuthMethod      = provider.AuthAWSAccessKey
	cfg.Backend         = backend.RClone
	cfg.BackendBin      = "rclone"
	cfg.Bucket          = "my-s3-bucket"
	cfg.Region          = "us-east-1"
	cfg.Source          = "/data/exports"
	cfg.VaultSecretPath = "secret/data/cloudcopy/aws"
	cfg.VaultToken      = []byte("hvs.test")
	cfg.VaultAuthMethod = config.VaultAuthToken
	return cfg
}

// ── Required field validation ─────────────────────────────────────────────────

func TestValidate_MissingProvider(t *testing.T) {
	cfg := validAzureConfig()
	cfg.Provider = ""
	assertValidationError(t, cfg, "--provider")
}

func TestValidate_MissingBucket(t *testing.T) {
	cfg := validAzureConfig()
	cfg.Bucket = ""
	assertValidationError(t, cfg, "--bucket")
}

func TestValidate_MissingSource(t *testing.T) {
	cfg := validAzureConfig()
	cfg.Source = ""
	assertValidationError(t, cfg, "--source")
}

func TestValidate_MissingVaultSecretPath(t *testing.T) {
	cfg := validAzureConfig()
	cfg.VaultSecretPath = ""
	assertValidationError(t, cfg, "--vault-secret-path")
}

func TestValidate_MissingVaultToken(t *testing.T) {
	cfg := validAzureConfig()
	cfg.VaultToken = nil
	assertValidationError(t, cfg, "--vault-token")
}

func TestValidate_MissingAppRoleID(t *testing.T) {
	cfg := validAzureConfig()
	cfg.VaultAuthMethod = config.VaultAuthAppRole
	cfg.VaultRoleID = nil
	cfg.VaultSecretID = []byte("sid")
	assertValidationError(t, cfg, "--vault-role-id")
}

func TestValidate_MissingAppRoleSecretID(t *testing.T) {
	cfg := validAzureConfig()
	cfg.VaultAuthMethod = config.VaultAuthAppRole
	cfg.VaultRoleID   = []byte("rid")
	cfg.VaultSecretID = nil
	assertValidationError(t, cfg, "--vault-secret-id")
}

func TestValidate_MissingK8sRole(t *testing.T) {
	cfg := validAzureConfig()
	cfg.VaultAuthMethod = config.VaultAuthKubernetes
	cfg.VaultK8sRole = ""
	assertValidationError(t, cfg, "--vault-k8s-role")
}

func TestValidate_InvalidBlockSize_Zero(t *testing.T) {
	cfg := validAzureConfig()
	cfg.BlockSizeMB = 0
	assertValidationError(t, cfg, "block-size-mb")
}

func TestValidate_InvalidBlockSize_TooLarge(t *testing.T) {
	cfg := validAzureConfig()
	cfg.BlockSizeMB = 101
	assertValidationError(t, cfg, "block-size-mb")
}

func TestValidate_WebhookURLRequired(t *testing.T) {
	cfg := validAzureConfig()
	cfg.SendWebhook = true
	cfg.WebhookURL  = ""
	assertValidationError(t, cfg, "--webhook-url")
}

func TestValidate_S3CompatRequiresEndpoint(t *testing.T) {
	cfg := validAWSConfig()
	cfg.Provider = provider.S3Compat
	cfg.Endpoint  = ""
	assertValidationError(t, cfg, "--endpoint")
}

func TestValidate_CollectsMultipleErrors(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Bucket          = ""
	cfg.Source          = ""
	cfg.VaultSecretPath = ""
	cfg.VaultToken      = []byte("hvs.x")
	cfg.VaultAuthMethod = config.VaultAuthToken
	err := cfg.Validate()
	if err == nil {
		t.Fatal("expected multiple errors")
	}
	errStr := err.Error()
	for _, expected := range []string{"--bucket", "--source", "--vault-secret-path"} {
		if !strings.Contains(errStr, expected) {
			t.Errorf("error should mention %q, got: %s", expected, errStr)
		}
	}
}

// ── Happy path ────────────────────────────────────────────────────────────────

func TestValidate_ValidAzure(t *testing.T) {
	if err := validAzureConfig().Validate(); err != nil {
		t.Errorf("valid Azure config failed: %v", err)
	}
}

func TestValidate_ValidAWS(t *testing.T) {
	if err := validAWSConfig().Validate(); err != nil {
		t.Errorf("valid AWS config failed: %v", err)
	}
}

func TestValidate_BypassVaultSkipsVaultValidation(t *testing.T) {
	cfg := validAzureConfig()
	cfg.BypassVault     = true
	cfg.VaultSecretPath = ""
	cfg.VaultToken      = nil
	if err := cfg.Validate(); err != nil {
		t.Errorf("bypass vault should skip vault validation: %v", err)
	}
}

// ── ResolveBackend ────────────────────────────────────────────────────────────

func TestResolveBackend_AzureDefaultsToAzCopy(t *testing.T) {
	cfg := validAzureConfig()
	cfg.Backend = ""
	cfg.ResolveBackend()
	if cfg.Backend != backend.AzCopy {
		t.Errorf("Azure should default to azcopy, got %s", cfg.Backend)
	}
	if cfg.BackendBin != "azcopy" {
		t.Errorf("BackendBin should be azcopy, got %s", cfg.BackendBin)
	}
}

func TestResolveBackend_AWSDefaultsToRClone(t *testing.T) {
	cfg := validAWSConfig()
	cfg.Backend    = ""
	cfg.BackendBin = ""
	cfg.ResolveBackend()
	if cfg.Backend != backend.RClone {
		t.Errorf("AWS should default to rclone, got %s", cfg.Backend)
	}
	if cfg.BackendBin != "rclone" {
		t.Errorf("BackendBin should be rclone, got %s", cfg.BackendBin)
	}
}

func TestResolveBackend_GCSDefaultsToRClone(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Provider = provider.GCS
	cfg.Backend  = ""
	cfg.ResolveBackend()
	if cfg.Backend != backend.RClone {
		t.Errorf("GCS should default to rclone, got %s", cfg.Backend)
	}
}

func TestResolveBackend_S3CompatDefaultsToRClone(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Provider = provider.S3Compat
	cfg.Backend  = ""
	cfg.ResolveBackend()
	if cfg.Backend != backend.RClone {
		t.Errorf("S3Compat should default to rclone, got %s", cfg.Backend)
	}
}

func TestResolveBackend_ExplicitOverrideRespected(t *testing.T) {
	cfg := validAzureConfig()
	cfg.Backend    = backend.RClone
	cfg.BackendBin = "rclone"
	cfg.ResolveBackend()
	if cfg.Backend != backend.RClone {
		t.Errorf("explicit rclone backend should be preserved")
	}
}

// ── CopyOptions ───────────────────────────────────────────────────────────────

func TestCopyOptions_MapsCorrectly(t *testing.T) {
	cfg := validAzureConfig()
	cfg.IncludePattern = "*.parquet"
	cfg.CapMbps        = 500
	cfg.DryRun         = true

	opts := cfg.CopyOptions()
	if opts.IncludePattern != "*.parquet" {
		t.Errorf("IncludePattern not mapped: %s", opts.IncludePattern)
	}
	if opts.CapMbps != 500 {
		t.Errorf("CapMbps not mapped: %d", opts.CapMbps)
	}
	if !opts.DryRun {
		t.Error("DryRun not mapped")
	}
}

// ── ZeroCredentials ───────────────────────────────────────────────────────────

func TestZeroCredentials_ZerosAllSecretFields(t *testing.T) {
	cfg := validAzureConfig()
	cfg.VaultToken    = []byte("hvs.supersecret")
	cfg.VaultRoleID   = []byte("role-id")
	cfg.VaultSecretID = []byte("secret-id")
	cfg.ZeroCredentials()
	for i, b := range cfg.VaultToken {
		if b != 0 {
			t.Errorf("VaultToken[%d] not zeroed", i)
		}
	}
	for i, b := range cfg.VaultRoleID {
		if b != 0 {
			t.Errorf("VaultRoleID[%d] not zeroed", i)
		}
	}
}

// ── NormalisedDestPath ────────────────────────────────────────────────────────

func TestNormalisedDestPath(t *testing.T) {
	tests := []struct{ in, want string }{
		{"/",           ""},
		{"",            ""},
		{"/landing/",   "landing"},
		{"landing/2024","landing/2024"},
		{"//double//",  "double"},
	}
	for _, tt := range tests {
		cfg := &config.Config{DestPath: tt.in}
		if got := cfg.NormalisedDestPath(); got != tt.want {
			t.Errorf("NormalisedDestPath(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

// ── helpers ───────────────────────────────────────────────────────────────────

func assertValidationError(t *testing.T, cfg *config.Config, expectedSubstr string) {
	t.Helper()
	err := cfg.Validate()
	if err == nil {
		t.Fatalf("expected validation error containing %q, got nil", expectedSubstr)
	}
	if !strings.Contains(err.Error(), expectedSubstr) {
		t.Errorf("error %q does not contain %q", err.Error(), expectedSubstr)
	}
}
