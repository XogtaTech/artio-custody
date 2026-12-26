package shard

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/token"
)

// Writer builds one shard file.
//
// Records must arrive in ascending key order. That is not a constraint the
// caller has to work for: compaction reads from a source that is already sorted
// by pan_hmac, because the batch path sorts by pan_hmac anyway for index
// locality. Section 11's "partition, then sort" pattern means each worker's
// output is already both partitioned and ordered.
//
// The file is written to a temporary name and renamed on Close, so a shard that
// appears in the directory is always complete. A half-written shard that a
// reader picked up would silently answer "not found" for the missing tail —
// which costs duplicate tokens, not an error.
type Writer struct {
	f      *os.File
	w      *bufio.Writer
	dir    *Dir
	own    bool   // dir is this writer's to close
	final  string // both by name, in dir
	tmp    string
	hdr    header
	sparse []byte

	count   uint64
	last    index.Key
	hasLast bool
	loBound index.Key
	hiBound index.Key
	hasHi   bool
	closed  bool
	aborted bool
}

// CreateOptions parameterises a new shard.
type CreateOptions struct {
	// Partition and Partitions identify which non-overlapping hash range this
	// shard covers. Keys outside the range are rejected — a misrouted key
	// would be invisible to every lookup, because routing sends it elsewhere.
	Partition  int
	Partitions int

	// Watermark is the highest token_id folded into this shard. Everything
	// after it must be served from the delta. Getting this wrong in either
	// direction loses mappings: too high and the delta skips rows that were
	// never compacted, too low and the delta re-reads rows harmlessly.
	Watermark int64
}

// Create opens a Writer for path.
func Create(path string, opts CreateOptions) (*Writer, error) {
	d, err := OpenDir(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	w, err := d.Create(filepath.Base(path), opts)
	if err != nil {
		return nil, errors.Join(err, d.Close())
	}
	w.own = true
	return w, nil
}

// Create opens a Writer for a name in the directory, which has to stay open until it is closed.
func (d *Dir) Create(name string, opts CreateOptions) (*Writer, error) {
	if opts.Partitions < 1 {
		return nil, fmt.Errorf("shard: partitions must be at least 1, got %d", opts.Partitions)
	}
	if opts.Partition < 0 || opts.Partition >= opts.Partitions {
		return nil, fmt.Errorf("shard: partition %d is outside 0..%d",
			opts.Partition, opts.Partitions-1)
	}

	// A new file, whatever a build that was killed has left under that name.
	tmp := "." + name + ".building"
	if err := d.Remove(tmp); err != nil {
		return nil, fmt.Errorf("shard: create %s: %w", tmp, err)
	}
	f, err := d.newFile(tmp)
	if err != nil {
		return nil, fmt.Errorf("shard: create %s: %w", tmp, err)
	}

	w := &Writer{
		f:     f,
		w:     bufio.NewWriterSize(f, 1<<20),
		dir:   d,
		final: name,
		tmp:   tmp,
		hdr: header{
			Version:      FormatVersion,
			Partition:    uint32(opts.Partition),  // #nosec G115 -- validated above: 0 <= Partition < Partitions
			Partitions:   uint32(opts.Partitions), // #nosec G115 -- validated above: 0 <= Partition < Partitions
			KeyLen:       index.Len,
			TokenLen:     token.Len,
			Watermark:    opts.Watermark,
			SparseStride: SparseStride,
		},
		loBound: index.PartitionLowerBound(opts.Partition, opts.Partitions),
	}
	if opts.Partition < opts.Partitions-1 {
		w.hiBound = index.PartitionLowerBound(opts.Partition+1, opts.Partitions)
		w.hasHi = true
	}

	// The header is rewritten on Close once count and offsets are known.
	if _, err := w.w.Write(make([]byte, HeaderLen)); err != nil {
		f.Close()
		_ = d.Remove(tmp)
		return nil, fmt.Errorf("shard: reserve header: %w", err)
	}
	return w, nil
}

// Append adds one mapping. Keys must be strictly ascending.
//
// Strictly, not merely non-decreasing: a repeated pan_hmac in a shard means the
// same PAN has two tokens, which is the invariant the whole platform exists to
// hold. Catching it here is cheap and catching it later is not.
func (w *Writer) Append(k index.Key, t token.Token) error {
	if w.closed {
		return ErrClosed
	}
	if t.IsZero() {
		return fmt.Errorf("shard: refusing to store the reserved zero token for key %v", k)
	}
	if w.hasLast {
		if c := k.Compare(w.last); c < 0 {
			return fmt.Errorf("%w: %v follows %v", ErrUnsorted, k, w.last)
		} else if c == 0 {
			return fmt.Errorf("shard: duplicate key %v — one PAN cannot hold two tokens", k)
		}
	}
	if k.Compare(w.loBound) < 0 || (w.hasHi && k.Compare(w.hiBound) >= 0) {
		return fmt.Errorf("%w: %v is not in partition %d of %d",
			ErrOutOfRange, k, w.hdr.Partition, w.hdr.Partitions)
	}

	if w.count%uint64(SparseStride) == 0 {
		w.sparse = append(w.sparse, k[:]...)
	}

	var rec [RecordLen]byte
	copy(rec[:index.Len], k[:])
	copy(rec[index.Len:], t[:])
	if _, err := w.w.Write(rec[:]); err != nil {
		return fmt.Errorf("shard: write record: %w", err)
	}

	w.last, w.hasLast = k, true
	w.count++
	return nil
}

// Count reports how many records have been appended.
func (w *Writer) Count() uint64 { return w.count }

// Close writes the sparse index and header, fsyncs, and renames into place.
func (w *Writer) Close() error {
	if w.closed {
		return nil
	}
	w.closed = true
	if w.own {
		defer func() { _ = w.dir.Close() }()
	}

	if w.aborted {
		w.f.Close()
		return w.dir.Remove(w.tmp)
	}

	w.hdr.Count = w.count
	w.hdr.SparseOffset = uint64(HeaderLen) + w.count*RecordLen

	if _, err := w.w.Write(w.sparse); err != nil {
		return w.failed(fmt.Errorf("shard: write sparse index: %w", err))
	}
	if err := w.w.Flush(); err != nil {
		return w.failed(fmt.Errorf("shard: flush: %w", err))
	}
	if _, err := w.f.WriteAt(w.hdr.marshal(), 0); err != nil {
		return w.failed(fmt.Errorf("shard: write header: %w", err))
	}

	// Shards are derived from Postgres and rebuildable, so this fsync is about
	// not serving a torn file after a crash rather than about durability of
	// the data itself.
	if err := w.f.Sync(); err != nil {
		return w.failed(fmt.Errorf("shard: sync: %w", err))
	}
	if err := w.f.Close(); err != nil {
		return w.failed(fmt.Errorf("shard: close: %w", err))
	}

	// Rename last: a shard is visible only once it is complete.
	if err := w.dir.Rename(w.tmp, w.final); err != nil {
		_ = w.dir.Remove(w.tmp)
		return fmt.Errorf("shard: rename into place: %w", err)
	}
	return w.dir.sync()
}

// Abort discards the partial file. Safe to defer alongside Close.
func (w *Writer) Abort() error {
	if w.closed {
		return nil
	}
	w.aborted = true
	return w.Close()
}

func (w *Writer) failed(err error) error {
	w.f.Close()
	_ = w.dir.Remove(w.tmp)
	return err
}
