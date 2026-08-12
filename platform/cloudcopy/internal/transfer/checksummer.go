package transfer

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const checksumBufSize = 64 * 1024 // 64 KB streaming buffer

// FileChecksum holds the checksum metadata for a single file.
type FileChecksum struct {
	RelativePath string `json:"path"`
	SizeBytes    int64  `json:"size_bytes"`
	SHA256       string `json:"sha256"`
	LastModified string `json:"last_modified"`
}

// ChecksumSummary is the aggregate result for the source.
type ChecksumSummary struct {
	SourceType string         `json:"source_type"` // "LOCAL" or "REMOTE"
	FilesHash  *string        `json:"files_hash"`  // nil for REMOTE
	TotalBytes int64          `json:"total_bytes"`
	FileCount  int            `json:"file_count"`
	Files      []FileChecksum `json:"files"`
}

// HasChecksums returns true if per-file checksums are available.
func (s *ChecksumSummary) HasChecksums() bool { return s.SourceType == "LOCAL" }

// RemoteSummary returns a summary for remote sources where pre-transfer
// checksums are not available. Downstream should use Azure blob Content-MD5.
func RemoteSummary() *ChecksumSummary {
	return &ChecksumSummary{
		SourceType: "REMOTE",
		Files:      []FileChecksum{},
	}
}

// Compute calculates SHA-256 checksums for the given source path.
// Returns a RemoteSummary if the source is an HTTP/HTTPS URL.
func Compute(sourcePath string) (*ChecksumSummary, error) {
	if IsRemote(sourcePath) {
		return RemoteSummary(), nil
	}

	info, err := os.Stat(sourcePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("source path does not exist: %s", sourcePath)
		}
		return nil, fmt.Errorf("stat source %s: %w", sourcePath, err)
	}

	var files []FileChecksum
	if info.IsDir() {
		files, err = checksumDir(sourcePath)
	} else {
		var fc FileChecksum
		fc, err = checksumFile(sourcePath, filepath.Dir(sourcePath))
		if err == nil {
			files = []FileChecksum{fc}
		}
	}
	if err != nil {
		return nil, err
	}

	// Sort by path for deterministic files_hash
	sort.Slice(files, func(i, j int) bool {
		return files[i].RelativePath < files[j].RelativePath
	})

	filesHash, err := computeFilesHash(files)
	if err != nil {
		return nil, err
	}

	var total int64
	for _, f := range files {
		total += f.SizeBytes
	}

	return &ChecksumSummary{
		SourceType: "LOCAL",
		FilesHash:  &filesHash,
		TotalBytes: total,
		FileCount:  len(files),
		Files:      files,
	}, nil
}

// checksumDir walks a directory and returns checksums for every regular file.
func checksumDir(root string) ([]FileChecksum, error) {
	var results []FileChecksum
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		fc, err := checksumFile(path, root)
		if err != nil {
			return err
		}
		results = append(results, fc)
		return nil
	})
	return results, err
}

// checksumFile computes the SHA-256 of a single file via streaming reads.
func checksumFile(path, base string) (FileChecksum, error) {
	f, err := os.Open(path) //nolint:gosec // path is validated by caller
	if err != nil {
		return FileChecksum{}, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()

	h := sha256.New()
	buf := make([]byte, checksumBufSize)
	var size int64
	for {
		n, err := f.Read(buf)
		if n > 0 {
			h.Write(buf[:n])
			size += int64(n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return FileChecksum{}, fmt.Errorf("read %s: %w", path, err)
		}
	}

	info, err := f.Stat()
	if err != nil {
		return FileChecksum{}, fmt.Errorf("stat %s: %w", path, err)
	}

	rel, err := filepath.Rel(base, path)
	if err != nil {
		rel = filepath.Base(path)
	}
	rel = filepath.ToSlash(rel) // always forward slashes in manifest

	return FileChecksum{
		RelativePath: rel,
		SizeBytes:    size,
		SHA256:       hex.EncodeToString(h.Sum(nil)),
		LastModified: info.ModTime().UTC().Format(time.RFC3339),
	}, nil
}

// computeFilesHash computes SHA-256 of all individual file SHA-256s
// concatenated in sorted-by-path order.
// Downstream can re-derive this from manifest entries without re-downloading.
func computeFilesHash(files []FileChecksum) (string, error) {
	if len(files) == 0 {
		return strings.Repeat("0", 64), nil
	}
	h := sha256.New()
	for _, f := range files { // already sorted by caller
		h.Write([]byte(f.SHA256))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
