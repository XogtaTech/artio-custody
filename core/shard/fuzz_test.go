package shard

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/token"
)

// FuzzOpen feeds arbitrary bytes to what reads a shard file. It may be refused, never panic, and one that opens answers
// every question that a service asks of it without one.
func FuzzOpen(f *testing.F) {
	path := filepath.Join(f.TempDir(), "s")
	w, err := Create(path, CreateOptions{Partition: 0, Partitions: 1, Watermark: 9})
	if err != nil {
		f.Fatal(err)
	}
	for i := range byte(5) {
		if err := w.Append(index.Key{i, 1}, token.Token{i, 2}); err != nil {
			f.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		f.Fatal(err)
	}
	good, err := os.ReadFile(path)
	if err != nil {
		f.Fatal(err)
	}
	with := func(at int, v uint64) []byte {
		b := append([]byte(nil), good...)
		binary.LittleEndian.PutUint64(b[at:], v)
		return b
	}
	f.Add(good)
	f.Add(good[:len(good)-1])
	f.Add(with(28, 1<<61))         // the count
	f.Add(with(44, ^uint64(0)-7))  // where the sparse index is
	f.Add(with(52, 1))             // a stride of one
	f.Add(with(12, 1<<32|1<<31-1)) // the partition
	f.Fuzz(func(t *testing.T, b []byte) {
		path := filepath.Join(t.TempDir(), "crafted")
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		r, err := Open(path)
		if err != nil {
			return
		}
		defer func() { _ = r.Close() }()
		keys := []index.Key{{}, {1, 1}, {2, 1}, {2, 2}, {0xff}}
		for _, k := range keys {
			r.Lookup(k)
		}
		if err := r.MergeScan(keys, func(int, token.Token) {}); err != nil {
			t.Fatal(err)
		}
		_ = r.Verify()
	})
}
