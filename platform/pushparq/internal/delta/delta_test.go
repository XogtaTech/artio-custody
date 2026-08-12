package delta

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/apache/arrow/go/v14/arrow"
	"github.com/apache/arrow/go/v14/arrow/array"
	"github.com/apache/arrow/go/v14/arrow/memory"
	"github.com/apache/arrow/go/v14/parquet"
	"github.com/apache/arrow/go/v14/parquet/pqarrow"
	deltago "github.com/rivian/delta-go"
	"github.com/rivian/delta-go/lock/filelock"
	"github.com/rivian/delta-go/state/filestate"
	"github.com/rivian/delta-go/storage"
	"github.com/rivian/delta-go/storage/filestore"
)

func TestLocalAppend(t *testing.T) {
	dir := t.TempDir()
	base := storage.NewPath(dir)
	store := filestore.New(base)
	table := deltago.NewTable(
		store,
		filelock.New(base, "_delta_log/_commit.lock", filelock.Options{Block: true}),
		filestate.New(base, "_delta_log/_commit.state"),
	)
	schema := deltago.SchemaTypeStruct{Type: deltago.Struct, Fields: []deltago.SchemaField{
		{Name: "id", Type: deltago.Long, Nullable: false, Metadata: map[string]any{}},
	}}
	metadata := deltago.NewTableMetaData("events", "", new(deltago.Format).Default(), schema, nil, nil)
	if err := table.Create(*metadata, new(deltago.Protocol).Default(), deltago.CommitInfo{}, nil); err != nil {
		t.Fatal(err)
	}

	dataPath := filepath.Join(dir, "part-000.parquet")
	writeParquet(t, dataPath)
	handle, err := Open(t.Context(), dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	version, err := handle.Append([]string{dataPath}, map[string]any{"source": "test"})
	if err != nil {
		t.Fatal(err)
	}
	if version != 1 {
		t.Fatalf("append version=%d, want 1", version)
	}
}

func TestRelativePathRejectsOutsideFile(t *testing.T) {
	if _, err := relativePath("/table", "/other/file.parquet"); err == nil {
		t.Fatal("outside data file accepted")
	}
}

func writeParquet(t *testing.T, path string) {
	t.Helper()
	schema := arrow.NewSchema([]arrow.Field{{Name: "id", Type: arrow.PrimitiveTypes.Int64}}, nil)
	builder := array.NewRecordBuilder(memory.DefaultAllocator, schema)
	defer builder.Release()
	builder.Field(0).(*array.Int64Builder).AppendValues([]int64{1, 2}, nil)
	record := builder.NewRecord()
	defer record.Release()
	table := array.NewTableFromRecords(schema, []arrow.Record{record})
	defer table.Release()
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := pqarrow.WriteTable(table, file, 2, parquet.NewWriterProperties(), pqarrow.DefaultWriterProps()); err != nil {
		t.Fatal(err)
	}
}
