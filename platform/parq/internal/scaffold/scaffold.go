// Package scaffold generates contract skeletons from evidence. v1
// implements the flagship source: an existing pullparq manifest (fields,
// fingerprint-compatible types, watermark come from real extraction
// evidence). from-source and from-loadcard follow.
package scaffold

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/xogtatech/parq/internal/contract"
)

type pullparqManifest struct {
	Mode   string `json:"mode"`
	Table  string `json:"table"`
	Source struct {
		Driver string `json:"driver"`
		Query  string `json:"query"`
	} `json:"source"`
	Schema struct {
		Fields []contract.Field `json:"fields"`
	} `json:"schema"`
	Watermark *struct {
		Column string `json:"column"`
	} `json:"watermark"`
}

// FromManifest builds a contract YAML skeleton from a pullparq manifest.
func FromManifest(manifestPath, name string) (string, error) {
	b, err := os.ReadFile(manifestPath)
	if err != nil {
		return "", err
	}
	var m pullparqManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return "", fmt.Errorf("parse manifest: %w", err)
	}
	if len(m.Schema.Fields) == 0 {
		return "", fmt.Errorf("manifest has no schema fields")
	}
	if name == "" {
		name = strings.ToLower(m.Table)
	}
	if name == "" {
		return "", fmt.Errorf("-name required (manifest has no table label)")
	}

	var sb strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&sb, format+"\n", a...) }

	w("contract: 1")
	w("name: %s", name)
	w("")
	w("source:")
	switch m.Mode {
	case "db2-unload":
		w("  kind: unload")
		w("  loadcard: TODO.ctl        # LOAD control card path/pattern")
		w("  data: TODO.dat            # UNLOAD dataset path/pattern")
		w("  code_page: cp037")
	case "snapshot":
		w("  kind: snapshot")
		w("  engine: %s", orTODO(m.Source.Driver))
		w("  dsn_ref: env:%s_DSN       # TODO: set the environment variable", strings.ToUpper(name))
		w("  table: %s", orTODO(m.Table))
	default: // sql
		w("  kind: sql")
		w("  engine: %s", orTODO(m.Source.Driver))
		w("  dsn_ref: env:%s_DSN       # TODO: set the environment variable", strings.ToUpper(name))
		if m.Table != "" {
			w("  table: %s", m.Table)
		} else {
			w("  query: |")
			w("    %s", strings.ReplaceAll(m.Source.Query, "\n", "\n    "))
		}
	}
	w("")
	if m.Watermark != nil && m.Watermark.Column != "" {
		w("extract:")
		w("  watermark_column: %s", m.Watermark.Column)
		w("")
	}
	w("schema:                       # generated from run evidence —")
	w("  fields:                     # fingerprint-comparable as-is")
	for _, f := range m.Schema.Fields {
		w("    - {name: %s, type: %q, nullable: %t}", f.Name, f.Type, f.Nullable)
	}
	w("")
	w("# transfer:                   # uncomment for extract-transfer-ingest")
	w("#   provider: azure           # azure | aws | gcs | s3compat")
	w("#   bucket: TODO")
	w("#   dest_path: %s", name)
	w("#   backend: native")
	w("#   auth_ref: vault:secret/data/%s-transfer", name)
	w("")
	w("destination:")
	w("  catalog:")
	w("    type: rest")
	w("    uri: TODO                 # catalog endpoint")
	w("    props_ref: env:CATALOG_PROPS")
	w("  table: raw.%s", name)
	w("  load:")
	w("    mode: append              # append | upsert | scd2")
	w("    # keys: [TODO]            # required for upsert/scd2")
	w("  # landed_prefix: TODO       # append: where transfer lands files")
	w("")
	w("policy:")
	w("  schema_check: fingerprint")
	w("  on_drift: fail")
	w("")
	w("dq:")
	w("  rules:")
	if k := firstNonNullable(m.Schema.Fields); k != "" {
		w("    - {check: not_null, columns: [%s], on_fail: fail}", k)
	} else {
		w("    - {check: row_count_min, value: 1, on_fail: fail}")
	}
	return sb.String(), nil
}

func orTODO(s string) string {
	if s == "" {
		return "TODO"
	}
	return s
}

func firstNonNullable(fields []contract.Field) string {
	for _, f := range fields {
		if !f.Nullable {
			return f.Name
		}
	}
	return ""
}
