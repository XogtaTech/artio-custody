package transfer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/xogtatech/cloudcopy/internal/config"
	"github.com/xogtatech/cloudcopy/internal/logging"
)

// JobStatus represents the outcome written to the manifest.
type JobStatus string

const (
	StatusSuccess JobStatus = "SUCCESS"
	StatusFailed  JobStatus = "FAILED"
	StatusAborted JobStatus = "ABORTED"
	StatusDryRun  JobStatus = "DRY_RUN"
)

// ManifestResult is returned by Writer.Write and passed to the Uploader.
type ManifestResult struct {
	Path   string
	SHA256 string
}

// ShortChecksum returns the last 8 hex characters for compact log output.
func (r *ManifestResult) ShortChecksum() string {
	if len(r.SHA256) < 8 {
		return r.SHA256
	}
	return r.SHA256[len(r.SHA256)-8:]
}

// manifest is the full JSON structure written to disk.
// encoding/json handles serialisation — no string interpolation.
type manifest struct {
	SchemaVersion string `json:"schema_version"`
	JobID         string `json:"job_id"`
	Timestamp     string `json:"timestamp"`
	Status        string `json:"status"`
	TriggerReady  bool   `json:"trigger_ready"`

	Source      string `json:"source"`
	Destination string `json:"destination"`

	BytesTransferred int64  `json:"bytes_transferred"`
	FilesTransferred int64  `json:"files_transferred"`
	ElapsedSeconds   int64  `json:"elapsed_seconds"`
	AzCopyStatus     string `json:"azcopy_status"`
	MD5Validation    string `json:"md5_validation"`
	PutMD5           bool   `json:"put_md5"`
	DryRun           bool   `json:"dry_run"`

	Recursive      bool   `json:"recursive"`
	Overwrite      string `json:"overwrite"`
	BlockSizeMB    int    `json:"block_size_mb"`
	IncludePattern string `json:"include_pattern"`
	ExcludePattern string `json:"exclude_pattern"`
	IncludeAfter   string `json:"include_after"`
	IncludeBefore  string `json:"include_before"`
	Tier           string `json:"tier"`

	Checksum checksumBlock `json:"checksum"`

	AzureAuthMethod string `json:"azure_auth_method"`
	VaultAddr       string `json:"vault_addr"`
	VaultSecretPath string `json:"vault_secret_path"`
	VaultAuthMethod string `json:"vault_auth_method"`

	LogFile string `json:"log_file"`

	// Added last — covers all fields above
	ManifestSHA256 string `json:"manifest_sha256,omitempty"`
}

type checksumBlock struct {
	Algorithm      string         `json:"algorithm"`
	SourceType     string         `json:"source_type"`
	FileCount      int            `json:"file_count"`
	TotalBytes     int64          `json:"total_bytes"`
	FilesHash      *string        `json:"files_hash"`
	ValidationNote string         `json:"validation_note,omitempty"`
	Files          []FileChecksum `json:"files"`
}

// Writer writes job manifests to the log directory.
type Writer struct {
	cfg *config.Config
	log *logging.Logger
}

// NewWriter creates a manifest Writer.
func NewWriter(cfg *config.Config, log *logging.Logger) *Writer {
	return &Writer{cfg: cfg, log: log}
}

// ManifestPath returns where the manifest will be written.
func (w *Writer) ManifestPath() string {
	return filepath.Join(w.cfg.LogDir, "manifest_"+w.cfg.JobID+".json")
}

// Write serialises and saves the manifest. The manifest_sha256 covers all
// other fields, so it is computed from the serialised body and appended last.
func (w *Writer) Write(
	status JobStatus,
	result *CopyResult,
	summary *ChecksumSummary,
	elapsedSec int64,
) (*ManifestResult, error) {

	m := w.buildManifest(status, result, summary, elapsedSec)

	// Serialise body without manifest_sha256 to compute checksum
	bodyBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal manifest body: %w", err)
	}

	hash := sha256.Sum256(bodyBytes)
	hashStr := hex.EncodeToString(hash[:])

	// Append checksum and trigger flag
	m.ManifestSHA256 = hashStr
	m.TriggerReady   = status == StatusSuccess

	finalBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal final manifest: %w", err)
	}

	path := w.ManifestPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create manifest dir: %w", err)
	}
	if err := os.WriteFile(path, finalBytes, 0o640); err != nil {
		return nil, fmt.Errorf("write manifest %s: %w", path, err)
	}

	w.log.Info("Manifest written → %s sha256=%s...", path, hashStr[:16])
	return &ManifestResult{Path: path, SHA256: hashStr}, nil
}

func (w *Writer) buildManifest(
	status JobStatus,
	result *CopyResult,
	summary *ChecksumSummary,
	elapsedSec int64,
) *manifest {

	dest := fmt.Sprintf("%s/%s/%s",
		w.cfg.Provider, w.cfg.Bucket, w.cfg.NormalisedDestPath())

	return &manifest{
		SchemaVersion:    "2.0",
		JobID:            w.cfg.JobID,
		Timestamp:        time.Now().UTC().Format(time.RFC3339),
		Status:           string(status),
		TriggerReady:     false, // set after SHA-256
		Source:           w.cfg.Source,
		Destination:      dest,
		BytesTransferred: result.BytesTransferred,
		FilesTransferred: result.FilesTransferred,
		ElapsedSeconds:   elapsedSec,
		AzCopyStatus:     result.FinalJobStatus,
		MD5Validation:    w.cfg.CheckMD5,
		PutMD5:           w.cfg.PutMD5,
		DryRun:           result.IsDryRun,
		Recursive:        w.cfg.Recursive,
		Overwrite:        w.cfg.Overwrite,
		BlockSizeMB:      w.cfg.BlockSizeMB,
		IncludePattern:   w.cfg.IncludePattern,
		ExcludePattern:   w.cfg.ExcludePattern,
		IncludeAfter:     w.cfg.IncludeAfter,
		IncludeBefore:    w.cfg.IncludeBefore,
		Tier:             w.cfg.Tier,
		Checksum:         w.buildChecksumBlock(summary),
		AzureAuthMethod:  string(w.cfg.AuthMethod),
		VaultAddr:        w.cfg.VaultAddr,
		VaultSecretPath:  w.cfg.VaultSecretPath,
		VaultAuthMethod:  string(w.cfg.VaultAuthMethod),
		LogFile: filepath.Join(w.cfg.LogDir,
			"cloudcopy-"+w.cfg.JobID+".log"),
	}
}

func (w *Writer) buildChecksumBlock(summary *ChecksumSummary) checksumBlock {
	blk := checksumBlock{
		Algorithm:  "SHA-256",
		SourceType: summary.SourceType,
		FileCount:  summary.FileCount,
		TotalBytes: summary.TotalBytes,
		FilesHash:  summary.FilesHash,
		Files:      summary.Files,
	}
	if !summary.HasChecksums() {
		blk.ValidationNote = "Source was remote. Use Azure blob Content-MD5 " +
			"(set by azcopy --put-md5) for per-file validation."
		blk.Files = []FileChecksum{}
	}
	if blk.Files == nil {
		blk.Files = []FileChecksum{}
	}
	return blk
}
