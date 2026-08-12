package ingest

import (
	"encoding/binary"
	"testing"

	"github.com/xogtatech/pushparq/internal/ice"
	"github.com/xogtatech/pushparq/internal/inmanifest"
)

func le64(v int64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, uint64(v))
	return b
}

// Healthcare CoW pruning: PATIENT_ID-bounded files vs a change batch.
func TestPruneHealthcareBounds(t *testing.T) {
	files := []ice.DataFileInfo{
		{Path: "p0", Lower: map[string][]byte{"PATIENT_ID": le64(100000)}, Upper: map[string][]byte{"PATIENT_ID": le64(199999)}},
		{Path: "p1", Lower: map[string][]byte{"PATIENT_ID": le64(200000)}, Upper: map[string][]byte{"PATIENT_ID": le64(299999)}},
		{Path: "p2", Lower: map[string][]byte{"PATIENT_ID": le64(300000)}, Upper: map[string][]byte{"PATIENT_ID": le64(399999)}},
		{Path: "p3"}, // no stats: unprunable, must stay affected
	}
	ks := &KeySet{
		Keys:    map[string]struct{}{"250000": {}, "260000": {}},
		KeyCols: []string{"PATIENT_ID"},
		IsInt:   true, MinInt: 250000, MaxInt: 260000,
		MinStr: "250000", MaxStr: "260000",
	}
	affected, pruned := Prune(files, ks)
	if pruned != 2 {
		t.Fatalf("pruned %d, want 2", pruned)
	}
	if len(affected) != 2 || affected[0].Path != "p1" || affected[1].Path != "p3" {
		t.Fatalf("affected = %+v, want p1 + p3(statless)", affected)
	}
}

func TestCheckSchemaMissingColumn(t *testing.T) {
	mf := []inmanifest.Field{
		{Name: "CLAIM_ID", Type: "bigint", Nullable: false},
		{Name: "ADJ_CD", Type: "varchar(4)", Nullable: true}, // not on table
	}
	tf := []ice.SchemaField{{Name: "claim_id", Type: "long", Required: true}}
	if err := CheckSchema(mf, tf); err == nil {
		t.Fatal("missing column not detected")
	}
	if err := CheckSchema(mf[:1], tf); err != nil {
		t.Fatalf("case-insensitive name match failed: %v", err)
	}
}
