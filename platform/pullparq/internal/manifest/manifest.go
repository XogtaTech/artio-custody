// Package manifest emits pullparq's chain-of-custody manifest: what was
// extracted, from where, with what schema, producing which bytes — and a
// hash chain across runs so the sequence is tamper-evident.
package manifest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/XogtaTech/gomainframe/copybook"
)

// Field is one leaf column as seen at the source.
type Field struct {
	Name     string `json:"name"`
	Type     string `json:"type"`     // canonical descriptor (see typeDesc)
	Nullable bool   `json:"nullable"` // DB2: carries a null-indicator byte
}

// Part is one parallel-extraction part file: its identity plus the exact
// partition query that produced it (per-part provenance).
type Part struct {
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
	Rows   int    `json:"rows"`
	Query  string `json:"query"`
}

// CombinedDigest hashes the ordered part digests into one set-level
// digest, so the manifest pins the exact set of parts, not just each part.
func CombinedDigest(parts []Part) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p.SHA256))
		h.Write([]byte{'\n'})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// Manifest is the JSON document written next to every output file.
type Manifest struct {
	ManifestVersion string `json:"manifest_version"`
	Tool            string `json:"tool"`
	ToolVersion     string `json:"tool_version"`

	Mode  string `json:"mode"` // "db2-unload" | "sql"
	Table string `json:"table,omitempty"`

	Source struct {
		LoadcardPath   string `json:"loadcard_path,omitempty"`
		LoadcardSHA256 string `json:"loadcard_sha256,omitempty"`
		DataPath       string `json:"data_path,omitempty"`
		DataSHA256     string `json:"data_sha256,omitempty"`
		Host           string `json:"host,omitempty"`
		Database       string `json:"database,omitempty"`
		Driver         string `json:"driver,omitempty"`
		DSN            string `json:"dsn,omitempty"` // credentials masked before recording
		Query          string `json:"query,omitempty"`
	} `json:"source"`

	Output struct {
		Path             string `json:"path"`
		Bytes            int64  `json:"bytes"`
		SHA256           string `json:"sha256"` // single file digest, or combined digest over parts
		Rows             int    `json:"rows"`
		Parts            []Part `json:"parts,omitempty"`             // parallel extraction: per-part identity
		ExternalLocation string `json:"external_location,omitempty"` // engine-side exports (CETAS): files written server-side
	} `json:"output"`

	Schema struct {
		Fields      []Field `json:"fields"`
		Fingerprint string  `json:"fingerprint"` // sha256 over canonical tuples
	} `json:"schema"`

	// Watermark records the inclusive upper bound this run extracted to;
	// the next run passes this manifest via -since-manifest to continue.
	Watermark *Watermark `json:"watermark,omitempty"`

	StartedAt   string `json:"started_at"`
	CompletedAt string `json:"completed_at"`

	Chain struct {
		PrevManifestSHA256 string `json:"prev_manifest_sha256,omitempty"`
		SelfSHA256         string `json:"self_sha256"`
	} `json:"chain"`
}

// Watermark is the incremental-extraction cursor.
type Watermark struct {
	Column string `json:"column"`
	Value  string `json:"value"` // exact textual form, engine-agnostic
}

// Load reads a manifest written by Finalize.
func Load(path string) (*Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse manifest %s: %w", path, err)
	}
	return &m, nil
}

func New(mode, table string) *Manifest {
	m := &Manifest{ManifestVersion: "1", Tool: "pullparq", ToolVersion: Version, Mode: mode, Table: table}
	m.StartedAt = time.Now().UTC().Format(time.RFC3339)
	return m
}

// Version is stamped into every manifest; overridden at build time via
//
//	-ldflags "-X .../internal/manifest.Version=v0.2.0"
var Version = "dev"

// ── Schema derivation ─────────────────────────────────────────────────

// FieldsFromNode flattens the leaf fields of a parsed schema tree (from
// db2.Parse or a copybook parse) into manifest Fields, in layout order.
func FieldsFromNode(root *copybook.Node) []Field {
	var out []Field
	var walk func(n *copybook.Node)
	walk = func(n *copybook.Node) {
		if len(n.Children) == 0 {
			if n.Drop || n.Name == "" {
				return
			}
			out = append(out, Field{
				Name:     n.Name,
				Type:     typeDesc(n),
				Nullable: n.HasNullInd,
			})
			return
		}
		for _, c := range n.Children {
			walk(c)
		}
	}
	walk(root)
	return out
}

// typeDesc builds a deterministic, compact descriptor from the node's
// declared type. It is intentionally source-level (what the LOAD card /
// copybook said), not Parquet-level: the fingerprint should change when
// the SOURCE schema changes, independent of writer mapping choices.
func typeDesc(n *copybook.Node) string {
	var b strings.Builder
	switch n.Usage {
	case copybook.Display:
		b.WriteString("display")
	case copybook.Comp1:
		b.WriteString("float32")
	case copybook.Comp2:
		b.WriteString("float64")
	default:
		// Remaining usages (binary, packed, ...) render by ordinal; stable
		// because the Usage enum is append-only in copyparq.
		fmt.Fprintf(&b, "usage%d", int(n.Usage))
	}
	if p := n.Pic; p != nil {
		fmt.Fprintf(&b, ":cat%d", int(p.Category))
		if p.Chars > 0 {
			fmt.Fprintf(&b, ":x%d", p.Chars)
		}
		if p.Digits > 0 {
			fmt.Fprintf(&b, ":d%d.s%d", p.Digits, p.Scale)
		}
		if p.Signed {
			b.WriteString(":signed")
		}
	}
	if n.VarLen > 0 {
		fmt.Fprintf(&b, ":var%d", n.VarLen)
	}
	if n.Occurs > 1 {
		fmt.Fprintf(&b, ":occurs%d", n.Occurs)
	}
	return b.String()
}

// Fingerprint computes sha256 over canonicalized (NAME_UPPER, type,
// nullable) tuples in a deterministic order. Same construction as the
// platform's schema fingerprints, so extract-side and ingest-side
// fingerprints are comparable.
func Fingerprint(fields []Field) string {
	canon := make([][3]string, 0, len(fields))
	for _, f := range fields {
		canon = append(canon, [3]string{
			strings.ToUpper(f.Name), f.Type, fmt.Sprintf("%t", f.Nullable),
		})
	}
	sort.Slice(canon, func(i, j int) bool { // order-independent
		if canon[i][0] != canon[j][0] {
			return canon[i][0] < canon[j][0]
		}
		return canon[i][1] < canon[j][1]
	})
	blob, _ := json.Marshal(canon)
	sum := sha256.Sum256(blob)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ── Hashing helpers ───────────────────────────────────────────────────

// FileSHA256 returns "sha256:<hex>" of a file's contents plus its size.
func FileSHA256(path string) (digest string, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), n, nil
}

// ── Finalize / write ──────────────────────────────────────────────────

// Finalize stamps completion time, links the previous manifest (if any),
// computes self_sha256 over the canonical bytes with the self hash empty,
// and writes the manifest to path.
func (m *Manifest) Finalize(path, prevManifestPath string) error {
	m.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	if prevManifestPath != "" {
		d, _, err := FileSHA256(prevManifestPath)
		if err != nil {
			return fmt.Errorf("read prev manifest: %w", err)
		}
		m.Chain.PrevManifestSHA256 = d
	}
	m.Chain.SelfSHA256 = ""
	pre, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	sum := sha256.Sum256(pre)
	m.Chain.SelfSHA256 = "sha256:" + hex.EncodeToString(sum[:])
	final, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(final, '\n'), 0o644)
}
