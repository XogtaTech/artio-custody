package index

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/XogtaTech/gomainframe/reader"
)

func TestBuildFixed(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "testdata", "types.dat"))
	if err != nil {
		t.Fatal(err)
	}
	offs, err := Build(data, reader.Config{Format: reader.Fixed, RecordLength: 41})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(offs, []int64{0, 41, 82}) {
		t.Fatalf("fixed offsets: got %v want [0 41 82]", offs)
	}
}

func TestBuildRDW(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "testdata", "odo.dat"))
	if err != nil {
		t.Fatal(err)
	}
	offs, err := Build(data, reader.DefaultConfig(reader.VariableRDW, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(offs, []int64{0, 18, 42}) {
		t.Fatalf("rdw offsets: got %v want [0 18 42]", offs)
	}
}

func TestShards(t *testing.T) {
	got := Shards(10, 3)
	want := [][2]int{{0, 4}, {4, 7}, {7, 10}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("shards: got %v want %v", got, want)
	}
	if s := Shards(2, 5); len(s) != 2 { // n capped at total
		t.Fatalf("shards cap: got %v", s)
	}
}
