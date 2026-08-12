package convert

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/XogtaTech/gomainframe/copybook"
	"github.com/XogtaTech/gomainframe/reader"
)

func TestBuildOffsetsFixed(t *testing.T) {
	path := filepath.Join("..", "testdata", "types.dat")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	root := &copybook.Node{}
	offs, err := buildOffsets(path, root, reader.Config{Format: reader.Fixed, RecordLength: 41}, fi.Size())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(offs, []int64{0, 41, 82}) {
		t.Fatalf("fixed offsets: got %v want [0 41 82]", offs)
	}
}

func TestBuildOffsetsRDW(t *testing.T) {
	path := filepath.Join("..", "testdata", "odo.dat")
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	offs, err := buildOffsets(path, &copybook.Node{}, reader.DefaultConfig(reader.VariableRDW, 0), fi.Size())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(offs, []int64{0, 18, 42}) {
		t.Fatalf("rdw offsets: got %v want [0 18 42]", offs)
	}
}
