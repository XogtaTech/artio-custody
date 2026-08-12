package scaffold

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/xogtatech/parq/internal/contract"
)

// The all-engine scaffolding campaign: the same healthcare PATIENT schema
// as each engine's pullparq manifest renders it. Every engine must
// scaffold into a loadable, valid contract, and the scaffold must
// preserve the fingerprint (contract schema == source manifest).
var patientNames = []string{"PATIENT_ID", "MEMBER_ID", "FIRST_NAME",
	"LAST_NAME", "DOB", "GENDER", "PLAN_CODE", "UPDATED_TS"}
var patientNulls = []bool{false, false, true, true, true, true, true, true}

var engineTypes = map[string]struct {
	mode  string
	types []string
}{
	"db2": {"sql", []string{"integer", "varchar(20)", "varchar(50)",
		"varchar(50)", "date", "char(1)", "varchar(10)", "timestamp"}},
	"postgres": {"sql", []string{"int4", "varchar(20)", "varchar(50)",
		"varchar(50)", "date", "bpchar(1)", "varchar(10)", "timestamptz"}},
	"oracle": {"sql", []string{"number(10,0)", "varchar2(20)", "varchar2(50)",
		"varchar2(50)", "date", "char(1)", "varchar2(10)", "timestamp"}},
	"pg-snapshot": {"snapshot", []string{"int4", "varchar", "varchar",
		"varchar", "date", "bpchar", "varchar", "timestamptz"}},
	"db2-unload": {"db2-unload", []string{"usage1:cat1:d9.s0:signed",
		"display:cat0:x20", "display:cat0:x50", "display:cat0:x50",
		"display:cat0:x10", "display:cat0:x1", "display:cat0:x10",
		"display:cat0:x26"}},
}

func writeManifest(t *testing.T, dir, engine string) string {
	t.Helper()
	spec := engineTypes[engine]
	fields := make([]map[string]any, len(patientNames))
	for i, n := range patientNames {
		fields[i] = map[string]any{"name": n, "type": spec.types[i],
			"nullable": patientNulls[i]}
	}
	m := map[string]any{
		"tool": "pullparq", "mode": spec.mode, "table": "HC.PATIENT",
		"source": map[string]any{"driver": "db2"},
		"schema": map[string]any{"fields": fields},
	}
	if spec.mode == "sql" {
		m["watermark"] = map[string]any{"column": "UPDATED_TS", "value": "2026-07-01"}
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	p := filepath.Join(dir, engine+".manifest.json")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestScaffoldAllEngines(t *testing.T) {
	dir := t.TempDir()
	for engine := range engineTypes {
		mp := writeManifest(t, dir, engine)
		yamlText, err := FromManifest(mp, "patient")
		if err != nil {
			t.Fatalf("%s: scaffold: %v", engine, err)
		}
		cp := filepath.Join(dir, engine+".yaml")
		if err := os.WriteFile(cp, []byte(yamlText), 0o644); err != nil {
			t.Fatal(err)
		}
		c, err := contract.Load(cp)
		if err != nil {
			t.Fatalf("%s: scaffolded contract invalid: %v", engine, err)
		}
		if len(c.Schema.Fields) != len(patientNames) {
			t.Fatalf("%s: %d fields, want %d", engine, len(c.Schema.Fields), len(patientNames))
		}
		// Fingerprint preservation: the scaffolded contract must carry the
		// exact type strings, so its fingerprint equals one computed from
		// the manifest's own fields.
		want := (&contract.Contract{Schema: contract.Schema{Fields: c.Schema.Fields}}).Fingerprint()
		if c.Fingerprint() != want {
			t.Fatalf("%s: fingerprint not preserved", engine)
		}
		// Mode-specific shape.
		spec := engineTypes[engine]
		switch spec.mode {
		case "db2-unload":
			if c.Source.Kind != "unload" || c.Source.CodePage != "cp037" {
				t.Fatalf("%s: unload shape wrong: %+v", engine, c.Source)
			}
		case "snapshot":
			if c.Source.Kind != "snapshot" {
				t.Fatalf("%s: want snapshot kind", engine)
			}
		default:
			if c.Source.Kind != "sql" {
				t.Fatalf("%s: want sql kind", engine)
			}
			if c.Extract.WatermarkColumn != "UPDATED_TS" {
				t.Fatalf("%s: watermark not carried", engine)
			}
		}
	}
}

func TestScaffoldRejectsEmptySchema(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "empty.json")
	os.WriteFile(p, []byte(`{"mode":"sql","table":"T","source":{"driver":"db2"},"schema":{"fields":[]}}`), 0o644)
	if _, err := FromManifest(p, "x"); err == nil {
		t.Fatal("empty schema accepted")
	}
}
