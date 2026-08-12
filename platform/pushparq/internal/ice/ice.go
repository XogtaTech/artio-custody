// Package ice is pushparq's Iceberg adapter. EVERY iceberg-go call in the
// tool lives in this file, deliberately: iceberg-go is pre-1.0 and its API
// moves, so uncertain call shapes are isolated here and marked // SEAM:.
// If the build pass finds drift, this is the only file to fix.
//
// Verified against the iceberg-go v0.6.0 commit stream:
//
//	Transaction.AddFiles(ctx, files []string, snapshotProps, ignoreDuplicates)
//	Transaction.ReplaceDataFiles(ctx, filesToDelete, filesToAdd []string, snapshotProps)
//	Transaction.NewRowDelta(snapshotProps)
//	Transaction.WriteEqualityDeletes(ctx, equalityFieldIDs, records)
//
// ReplaceDataFiles is the current, version-compatible copy-on-write update
// primitive. Iceberg v2+ tables can also use RowDelta with equality or position
// deletes for merge-on-read updates; that is a separate execution strategy, not
// a prerequisite for Iceberg update support.
package ice

import (
	"context"
	"fmt"
	"strings"

	"github.com/apache/iceberg-go"
	"github.com/apache/iceberg-go/catalog"
	"github.com/apache/iceberg-go/table"
)

// Handle wraps an open catalog + table.
type Handle struct {
	Cat catalog.Catalog
	Tbl *table.Table
}

// Open loads a catalog and table.
//
//	catalogType: "rest" | "glue" | "sql" | "hive"
//	uri:         catalog endpoint (REST URI, metastore URI, ...)
//	ident:       namespace.table (dots separate levels)
//	props:       extra catalog properties (credentials, warehouse, ...)
func Open(ctx context.Context, catalogType, uri, ident string, props map[string]string) (*Handle, error) {
	p := iceberg.Properties{"type": catalogType, "uri": uri}
	for k, v := range props {
		p[k] = v
	}
	// SEAM: catalog loading. v0.6.0 registers implementations under type
	// names and loads by properties. If this signature drifted, the
	// replacement is catalog.LoadCatalog(ctx, name, props) or the
	// per-implementation constructor (e.g. rest.NewCatalog).
	cat, err := catalog.Load(ctx, "pushparq", p)
	if err != nil {
		return nil, fmt.Errorf("load catalog (%s %s): %w", catalogType, uri, err)
	}
	// SEAM: table identifiers. v0.6.0 uses table.Identifier ([]string).
	tbl, err := cat.LoadTable(ctx, strings.Split(ident, "."))
	if err != nil {
		return nil, fmt.Errorf("load table %s: %w", ident, err)
	}
	return &Handle{Cat: cat, Tbl: tbl}, nil
}

// SchemaFields returns (name, type-string, required) for every top-level
// field of the table's current schema — the comparison side for the
// pullparq fingerprint check.
func (h *Handle) SchemaFields() []SchemaField {
	sch := h.Tbl.Schema()
	out := make([]SchemaField, 0, len(sch.Fields()))
	for _, f := range sch.Fields() {
		out = append(out, SchemaField{
			Name:     f.Name,
			Type:     f.Type.String(),
			Required: f.Required,
		})
	}
	return out
}

type SchemaField struct {
	Name     string
	Type     string
	Required bool
}

// AppendFiles commits already-written Parquet files to the table without
// rewriting them (Iceberg add_files semantics).
func (h *Handle) AppendFiles(ctx context.Context, paths []string, props map[string]string) error {
	txn := h.Tbl.NewTransaction()
	// SEAM: verified signature from the v0.6+ commit stream; the final
	// bool is ignoreDuplicates (false = error on already-referenced file).
	if err := txn.AddFiles(ctx, paths, iceberg.Properties(props), false); err != nil {
		return fmt.Errorf("add files: %w", err)
	}
	// SEAM: commit shape. Alternatives if drifted: txn.Commit(ctx)
	// returning (*table.Table, error).
	if _, err := txn.Commit(ctx); err != nil {
		return fmt.Errorf("commit append: %w", err)
	}
	return nil
}

// ReplaceFiles atomically updates the table by swapping data files:
// filesToDelete leave and filesToAdd join in one copy-on-write snapshot.
func (h *Handle) ReplaceFiles(ctx context.Context, filesToDelete, filesToAdd []string, props map[string]string) error {
	txn := h.Tbl.NewTransaction()
	if err := txn.ReplaceDataFiles(ctx, filesToDelete, filesToAdd, iceberg.Properties(props)); err != nil {
		return fmt.Errorf("replace data files: %w", err)
	}
	if _, err := txn.Commit(ctx); err != nil {
		return fmt.Errorf("commit replace: %w", err)
	}
	return nil
}

// DataFileInfo describes one live data file with per-column bounds for
// client-side pruning.
type DataFileInfo struct {
	Path        string
	RecordCount int64
	// Lower/Upper bounds per column NAME, in Iceberg single-value binary
	// serialization (int64: 8-byte little-endian; string: UTF-8 bytes).
	Lower map[string][]byte
	Upper map[string][]byte
}

// PlanDataFiles lists the table's current live data files with bounds.
func (h *Handle) PlanDataFiles(ctx context.Context) ([]DataFileInfo, error) {
	// Column-ID -> name mapping for bounds keys.
	idToName := map[int]string{}
	for _, f := range h.Tbl.Schema().Fields() {
		idToName[int(f.ID)] = f.Name
	}

	// SEAM: file planning. v0.6.0 exposes a scan whose plan yields
	// FileScanTask{File iceberg.DataFile, ...}. If Scan options drifted,
	// the fallback is walking CurrentSnapshot().Manifests + entries.
	scan := h.Tbl.Scan()
	tasks, err := scan.PlanFiles(ctx)
	if err != nil {
		return nil, fmt.Errorf("plan files: %w", err)
	}
	var out []DataFileInfo
	for _, t := range tasks {
		df := t.File
		info := DataFileInfo{
			Path:        df.FilePath(),
			RecordCount: df.Count(),
			Lower:       map[string][]byte{},
			Upper:       map[string][]byte{},
		}
		// SEAM: bounds accessors — LowerBoundValues/UpperBoundValues
		// map[int][]byte per the DataFile interface.
		for id, v := range df.LowerBoundValues() {
			if name, ok := idToName[id]; ok {
				info.Lower[name] = v
			}
		}
		for id, v := range df.UpperBoundValues() {
			if name, ok := idToName[id]; ok {
				info.Upper[name] = v
			}
		}
		out = append(out, info)
	}
	return out, nil
}

// ReadFile opens a table data file for reading through the table's FileIO
// (so object-store credentials come from catalog/table config).
func (h *Handle) ReadFile(ctx context.Context, path string) ([]byte, error) {
	// SEAM: FileIO access. v0.6.0: table.FS() (or .IO()) returns an
	// iceio.IO with Open(path) -> File (io.ReadCloser + ReaderAt).
	fs, err := h.Tbl.FS(ctx)
	if err != nil {
		return nil, fmt.Errorf("table io: %w", err)
	}
	f, err := fs.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	var buf []byte
	tmp := make([]byte, 1<<20)
	for {
		n, rerr := f.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if rerr != nil {
			break
		}
	}
	return buf, nil
}

// WriteFile writes bytes to a path under the table location through the
// table's FileIO.
func (h *Handle) WriteFile(ctx context.Context, path string, data []byte) error {
	fs, err := h.Tbl.FS(ctx)
	if err != nil {
		return fmt.Errorf("table io: %w", err)
	}
	// SEAM: write side of FileIO — iceio.WriteFileIO with
	// Create(path) (FileWriter, error), FileWriter being io.WriteCloser.
	wfs, ok := fs.(interface {
		Create(string) (interface {
			Write([]byte) (int, error)
			Close() error
		}, error)
	})
	if !ok {
		return fmt.Errorf("table io does not support writes")
	}
	w, err := wfs.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := w.Write(data); err != nil {
		_ = w.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	return w.Close()
}

// DataLocation returns the directory new data files should be written
// under.
func (h *Handle) DataLocation() string {
	// SEAM: metadata accessor — Location() on table metadata.
	return strings.TrimRight(h.Tbl.Location(), "/") + "/data"
}
