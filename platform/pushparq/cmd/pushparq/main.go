// pushparq: Go-native table ingest with chain-of-custody manifests.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/xogtatech/pushparq/internal/catalogprofile"
	deltaadapter "github.com/xogtatech/pushparq/internal/delta"
	"github.com/xogtatech/pushparq/internal/ice"
	"github.com/xogtatech/pushparq/internal/ingest"
	"github.com/xogtatech/pushparq/internal/inmanifest"
)

func usage() {
	fmt.Fprintf(os.Stderr, `pushparq — table ingest with chain-of-custody manifests

Usage:
  pushparq append -input-manifest <m.json> -object-prefix <s3://.../landed> \
	-table-format iceberg -catalog-provider rest -catalog-uri <uri> -table ns.tbl [options]
  pushparq upsert -input-manifest <m.json> -key <col[,col...]> \
			-table-format iceberg -catalog-provider rest -catalog-uri <uri> -table ns.tbl [options]

Common options:
	-table-format string      iceberg | delta (default iceberg)
	-catalog-provider string  rest | polaris | unity | glue | sql | hive | path
	-catalog-type string      deprecated alias for -catalog-provider
  -catalog-uri string    catalog endpoint
  -catalog-props string  extra catalog properties: k=v[,k=v...] (credentials etc.)
						 defaults to PUSHPARQ_CATALOG_PROPS
  -table string          table identifier, namespace.table
  -input-manifest string pullparq manifest for the batch
  -ingest-manifest string output path (default: <input-manifest>.ingest.json)

append options:
  -object-prefix string  object-store prefix where cloudcopy landed the files;
                         each manifest part maps to <prefix>/<basename>

upsert options:
  -key string            merge key column(s), comma-separated
`)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "append":
		os.Exit(runAppend(os.Args[2:]))
	case "upsert":
		os.Exit(runUpsert(os.Args[2:]))
	case "-h", "--help", "help":
		usage()
		os.Exit(0)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

// ── shared plumbing ───────────────────────────────────────────────────

type commonFlags struct {
	tableFormat, catalogProvider, catalogType string
	catalogURI, catalogProps                  string
	table, inputManifest, ingestManifest      string
}

func addCommon(fs *flag.FlagSet) *commonFlags {
	c := &commonFlags{}
	fs.StringVar(&c.tableFormat, "table-format", "iceberg", "table format")
	fs.StringVar(&c.catalogProvider, "catalog-provider", "", "catalog provider")
	fs.StringVar(&c.catalogType, "catalog-type", "", "deprecated alias for catalog provider")
	fs.StringVar(&c.catalogURI, "catalog-uri", "", "catalog endpoint")
	fs.StringVar(&c.catalogProps, "catalog-props", "", "extra catalog properties k=v[,k=v]")
	fs.StringVar(&c.table, "table", "", "table identifier namespace.table")
	fs.StringVar(&c.inputManifest, "input-manifest", "", "pullparq manifest")
	fs.StringVar(&c.ingestManifest, "ingest-manifest", "", "ingest manifest output")
	return c
}

func (c *commonFlags) validate() error {
	if c.catalogURI == "" || c.table == "" || c.inputManifest == "" {
		return fmt.Errorf("requires -catalog-uri, -table and -input-manifest")
	}
	if c.ingestManifest == "" {
		c.ingestManifest = c.inputManifest + ".ingest.json"
	}
	if c.catalogProps == "" {
		c.catalogProps = os.Getenv("PUSHPARQ_CATALOG_PROPS")
	}
	if c.catalogProvider != "" && c.catalogType != "" && c.catalogProvider != c.catalogType {
		return fmt.Errorf("-catalog-provider and -catalog-type conflict")
	}
	if c.catalogProvider == "" {
		c.catalogProvider = c.catalogType
	}
	if c.catalogProvider == "" {
		c.catalogProvider = "rest"
	}
	switch c.tableFormat {
	case "iceberg":
		if _, _, err := catalogprofile.Iceberg(c.catalogProvider, nil); err != nil {
			return err
		}
	case "delta":
		if c.catalogProvider != "path" && c.catalogProvider != "unity" {
			return fmt.Errorf("catalog provider %q does not support delta", c.catalogProvider)
		}
	default:
		return fmt.Errorf("table format %q invalid (iceberg|delta)", c.tableFormat)
	}
	return nil
}

func (c *commonFlags) icebergConfig() (string, map[string]string, error) {
	if c.tableFormat != "iceberg" {
		return "", nil, fmt.Errorf("table format %s is not iceberg", c.tableFormat)
	}
	return catalogprofile.Iceberg(c.catalogProvider, c.props())
}

func (c *commonFlags) deltaTableURI() (string, error) {
	if c.catalogProvider == "path" {
		return c.catalogURI, nil
	}
	if tableURI := c.props()["delta.table-uri"]; tableURI != "" {
		return tableURI, nil
	}
	return "", fmt.Errorf("unity Delta append requires catalog property delta.table-uri from catalog resolution")
}

func (c *commonFlags) props() map[string]string {
	out := map[string]string{}
	if c.catalogProps == "" {
		return out
	}
	for _, kv := range strings.Split(c.catalogProps, ",") {
		if k, v, ok := strings.Cut(strings.TrimSpace(kv), "="); ok {
			out[k] = v
		}
	}
	return out
}

// ingestManifest is pushparq's own chain-closing record.
type ingestManifest struct {
	Tool            string   `json:"tool"`
	Mode            string   `json:"mode"`
	TableFormat     string   `json:"table_format"`
	CatalogProvider string   `json:"catalog_provider"`
	Table           string   `json:"table"`
	CatalogURI      string   `json:"catalog_uri"`
	InputSHA256     string   `json:"input_manifest_sha256"`
	Files           []string `json:"files"`
	TableVersion    *int64   `json:"table_version,omitempty"`

	// upsert statistics
	FilesScanned   int   `json:"files_scanned,omitempty"`
	FilesPruned    int   `json:"files_pruned,omitempty"`
	FilesRewritten int   `json:"files_rewritten,omitempty"`
	RowsDropped    int64 `json:"rows_dropped,omitempty"`
	RowsKept       int64 `json:"rows_kept,omitempty"`

	StartedAt   string `json:"started_at"`
	CompletedAt string `json:"completed_at"`
	SelfSHA256  string `json:"self_sha256"`
}

func newIngestManifest(mode string, c *commonFlags) (*ingestManifest, error) {
	inHash, err := hashFile(c.inputManifest)
	if err != nil {
		return nil, fmt.Errorf("hash input manifest: %w", err)
	}
	return &ingestManifest{
		Tool: "pushparq", Mode: mode, TableFormat: c.tableFormat,
		CatalogProvider: c.catalogProvider, Table: c.table, CatalogURI: c.catalogURI,
		InputSHA256: inHash, StartedAt: time.Now().UTC().Format(time.RFC3339),
	}, nil
}

func (im *ingestManifest) finalize(path string) error {
	im.CompletedAt = time.Now().UTC().Format(time.RFC3339)
	im.SelfSHA256 = ""
	pre, err := json.MarshalIndent(im, "", "  ")
	if err != nil {
		return err
	}
	sum := sha256.Sum256(pre)
	im.SelfSHA256 = "sha256:" + hex.EncodeToString(sum[:])
	final, err := json.MarshalIndent(im, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(final, '\n'), 0o644)
}

func hashFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ── append ────────────────────────────────────────────────────────────

func runAppend(args []string) int {
	fs := flag.NewFlagSet("append", flag.ExitOnError)
	c := addCommon(fs)
	objectPrefix := fs.String("object-prefix", "", "object prefix where the files were landed")
	_ = fs.Parse(args)
	if err := c.validate(); err != nil {
		fmt.Fprintln(os.Stderr, "append:", err)
		return 2
	}
	if *objectPrefix == "" {
		fmt.Fprintln(os.Stderr, "append requires -object-prefix")
		return 2
	}

	m, err := inmanifest.Load(c.inputManifest)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	prefix := strings.TrimRight(*objectPrefix, "/")
	var paths []string
	for _, p := range m.DataFiles() {
		paths = append(paths, prefix+"/"+filepath.Base(p.Path))
	}

	im, err := newIngestManifest("append", c)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	im.Files = paths

	ctx := context.Background()
	switch c.tableFormat {
	case "iceberg":
		catalogType, props, err := c.icebergConfig()
		if err != nil {
			fmt.Fprintln(os.Stderr, "append:", err)
			return 2
		}
		h, err := ice.Open(ctx, catalogType, c.catalogURI, c.table, props)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if err := ingest.CheckSchema(m.Schema.Fields, h.SchemaFields()); err != nil {
			fmt.Fprintln(os.Stderr, "schema check:", err)
			return 1
		}
		if err := h.AppendFiles(ctx, paths, map[string]string{
			"pushparq.input-manifest-sha256": im.InputSHA256,
		}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	case "delta":
		tableURI, err := c.deltaTableURI()
		if err != nil {
			fmt.Fprintln(os.Stderr, "append:", err)
			return 2
		}
		h, err := deltaadapter.Open(ctx, tableURI, c.props())
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fields, err := h.SchemaFields()
		if err != nil {
			fmt.Fprintln(os.Stderr, "schema check:", err)
			return 1
		}
		fieldNames := make([]string, 0, len(fields))
		for _, field := range fields {
			fieldNames = append(fieldNames, field.Name)
		}
		if err := ingest.CheckSchemaNames(m.Schema.Fields, fieldNames); err != nil {
			fmt.Fprintln(os.Stderr, "schema check:", err)
			return 1
		}
		version, err := h.Append(paths, map[string]any{
			"pushparq.input-manifest-sha256": im.InputSHA256,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		im.TableVersion = &version
	}
	if err := im.finalize(c.ingestManifest); err != nil {
		fmt.Fprintln(os.Stderr, "write ingest manifest:", err)
		return 1
	}
	fmt.Printf("pushparq: appended %d files to %s\nmanifest: %s\n", len(paths), c.table, c.ingestManifest)
	return 0
}

// ── upsert ────────────────────────────────────────────────────────────

func runUpsert(args []string) int {
	fs := flag.NewFlagSet("upsert", flag.ExitOnError)
	c := addCommon(fs)
	keys := fs.String("key", "", "merge key column(s), comma-separated")
	_ = fs.Parse(args)
	if err := c.validate(); err != nil {
		fmt.Fprintln(os.Stderr, "upsert:", err)
		return 2
	}
	if *keys == "" {
		fmt.Fprintln(os.Stderr, "upsert requires -key")
		return 2
	}
	if c.tableFormat != "iceberg" {
		fmt.Fprintln(os.Stderr, "upsert: delta is append-only; apply SCD and merge semantics in the transform layer")
		return 2
	}
	keyCols := strings.Split(*keys, ",")
	for i := range keyCols {
		keyCols[i] = strings.TrimSpace(keyCols[i])
	}

	m, err := inmanifest.Load(c.inputManifest)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := m.VerifyLocal(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var batchLocal []string
	for _, p := range m.DataFiles() {
		batchLocal = append(batchLocal, p.Path)
	}

	ctx := context.Background()
	catalogType, props, err := c.icebergConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "upsert:", err)
		return 2
	}
	h, err := ice.Open(ctx, catalogType, c.catalogURI, c.table, props)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := ingest.CheckSchema(m.Schema.Fields, h.SchemaFields()); err != nil {
		fmt.Fprintln(os.Stderr, "schema check:", err)
		return 1
	}

	ks, err := ingest.BuildKeySet(batchLocal, keyCols)
	if err != nil {
		fmt.Fprintln(os.Stderr, "key set:", err)
		return 1
	}

	files, err := h.PlanDataFiles(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	affected, pruned := ingest.Prune(files, ks)
	if pruned == 0 && len(affected) == len(files) && len(files) > 4 {
		fmt.Fprintf(os.Stderr, "warning: pruning eliminated 0 of %d files — "+
			"partition or sort the table by %s to avoid full rewrites\n",
			len(files), keyCols[0])
	}

	im, err := newIngestManifest("upsert", c)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	im.FilesScanned, im.FilesPruned = len(files), pruned

	dataDir := h.DataLocation()
	var toDelete, toAdd []string

	// Rewrite affected files (drop superseded rows).
	for _, f := range affected {
		data, err := h.ReadFile(ctx, f.Path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		out, kept, dropped, err := ingest.RewriteDrop(ctx, data, ks)
		if err != nil {
			fmt.Fprintf(os.Stderr, "rewrite %s: %v\n", f.Path, err)
			return 1
		}
		if dropped == 0 {
			continue // pruning false positive — leave the file alone
		}
		im.FilesRewritten++
		im.RowsDropped += dropped
		im.RowsKept += kept
		toDelete = append(toDelete, f.Path)
		if kept > 0 {
			np := fmt.Sprintf("%s/pushparq-rw-%s.parquet", dataDir, randHex(12))
			if err := h.WriteFile(ctx, np, out); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			toAdd = append(toAdd, np)
		}
	}

	// Land the change batch itself as new data files.
	for _, lp := range batchLocal {
		data, err := os.ReadFile(lp)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		np := fmt.Sprintf("%s/pushparq-in-%s.parquet", dataDir, randHex(12))
		if err := h.WriteFile(ctx, np, data); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		toAdd = append(toAdd, np)
	}
	im.Files = toAdd

	if err := h.ReplaceFiles(ctx, toDelete, toAdd, map[string]string{
		"pushparq.input-manifest-sha256": im.InputSHA256,
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := im.finalize(c.ingestManifest); err != nil {
		fmt.Fprintln(os.Stderr, "write ingest manifest:", err)
		return 1
	}
	fmt.Printf("pushparq: upsert into %s — %d scanned, %d pruned, %d rewritten, %d rows superseded\nmanifest: %s\n",
		c.table, im.FilesScanned, im.FilesPruned, im.FilesRewritten, im.RowsDropped, c.ingestManifest)
	return 0
}
