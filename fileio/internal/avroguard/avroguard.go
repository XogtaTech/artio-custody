// Package avroguard reads Avro object container files (OCF) without handing
// unchecked bytes to github.com/hamba/avro/v2.
//
// hamba/avro v2.31.0 carries three advisories with no fixed release:
//
//   - GO-2026-5046 (CPU exhaustion): the array and map decoders loop over a
//     block count read from the wire without checking for an error inside the
//     loop, so a count of 2^62 followed by end of input spins a core.
//   - GO-2026-5047 (integer overflow): a block count of MinInt64 negates to
//     itself, cumulative counts overflow, and a negative block size reaches
//     make() and panics.
//   - GO-2026-5048 (unbounded map allocation): the map decoder has no
//     equivalent of MaxSliceAllocSize, and the generic reader
//     (Reader.ReadNext, ReadArrayCB) has no bound on arrays either.
//
// The library's own container reader adds two more: it allocates whatever
// block size the file declares (make([]byte, size), before any data has
// arrived) and decompresses deflate and zstandard blocks without a ceiling.
//
// So this package owns everything from the file's first byte to the start
// of a datum. It parses the header and every block itself, with a ceiling on
// each size and count, decompresses with a ceiling on the output, and then
// walks every datum in the block against the schema — every length, count,
// union branch, enum index and nesting level — before hamba sees a byte of
// it. A block that passes is well formed by construction: every count the
// library will loop over has been walked once already, within budget, so the
// three loops the advisories describe never meet a value they cannot
// survive. Decoding is then hamba's job, under a dedicated avro.Config (not
// the global default) and behind a recover, so a defect we did not foresee
// becomes an error rather than a crashed worker.
//
// The same file is kept in artio-ingest (artio-extract/internal/avroguard),
// artio-custody (fileio/internal/avroguard) and artio-dr
// (artio-drd/internal/avroguard). Change all three together.
package avroguard

import (
	"bufio"
	"bytes"
	"compress/flate"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"

	"github.com/golang/snappy"
	"github.com/hamba/avro/v2"
	"github.com/klauspost/compress/zstd"
)

// ErrLimit marks a file refused because it exceeds a Limits ceiling, as
// opposed to one that is merely malformed. Both are errors; this lets a
// caller tell the operator which knob to turn.
var ErrLimit = errors.New("avro: limit exceeded")

// ErrMalformed marks a file that is not valid Avro.
var ErrMalformed = errors.New("avro: malformed")

// Limits bounds what one container file may make the reader do. A zero field
// takes its default from DefaultLimits.
type Limits struct {
	// MaxHeaderBytes bounds the header: magic, metadata and sync marker.
	// The schema lives in it, and an Iceberg manifest also carries the table
	// schema and partition spec there, so it is generous.
	MaxHeaderBytes int64
	// MaxMetaEntries bounds the number of metadata keys in the header.
	MaxMetaEntries int64
	// MaxBlockBytes bounds one block, both as stored and once decompressed.
	MaxBlockBytes int64
	// MaxBlockRecords bounds the record count a block header may declare.
	MaxBlockRecords int64
	// MaxValueBytes bounds one string, bytes or fixed value.
	MaxValueBytes int64
	// MaxItems bounds the elements of one array or map, summed across all
	// of its blocks.
	MaxItems int64
	// MaxDepth bounds how deeply one datum nests (records, arrays, maps,
	// unions, named references). A recursive schema is legal Avro; data
	// that recurses without limit is not something a feed or a manifest
	// needs, and it is how a decoder's stack is exhausted.
	MaxDepth int
	// MaxSchemaDepth bounds JSON nesting in the schema text, checked before
	// the schema is parsed.
	MaxSchemaDepth int
	// MaxZeroWidth bounds, per block, the values that occupy no bytes at
	// all (null, fixed(0), a record with no fields). Everything else costs
	// at least one byte, so with this bound the work a block can ask for is
	// proportional to its size.
	MaxZeroWidth int64
	// MaxRecords bounds the records in the whole file. Zero is unlimited.
	MaxRecords int64
	// MaxTotalBytes bounds the decompressed bytes of the whole file. Zero is
	// unlimited. A caller that keeps every record in memory should set it.
	MaxTotalBytes int64
}

// DefaultLimits are generous for real files: an Iceberg manifest targets
// 8 MiB, Avro writers cut blocks at 16 KiB to 1 MiB, and a customer extract
// has string columns, not 16 MiB blobs.
func DefaultLimits() Limits {
	return Limits{
		MaxHeaderBytes:  32 << 20,
		MaxMetaEntries:  1024,
		MaxBlockBytes:   64 << 20,
		MaxBlockRecords: 1 << 22,
		MaxValueBytes:   16 << 20,
		MaxItems:        1 << 22,
		MaxDepth:        128,
		MaxSchemaDepth:  512,
		MaxZeroWidth:    1 << 20,
	}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	if l.MaxHeaderBytes <= 0 {
		l.MaxHeaderBytes = d.MaxHeaderBytes
	}
	if l.MaxMetaEntries <= 0 {
		l.MaxMetaEntries = d.MaxMetaEntries
	}
	if l.MaxBlockBytes <= 0 {
		l.MaxBlockBytes = d.MaxBlockBytes
	}
	if l.MaxBlockRecords <= 0 {
		l.MaxBlockRecords = d.MaxBlockRecords
	}
	if l.MaxValueBytes <= 0 {
		l.MaxValueBytes = d.MaxValueBytes
	}
	if l.MaxItems <= 0 {
		l.MaxItems = d.MaxItems
	}
	if l.MaxDepth <= 0 {
		l.MaxDepth = d.MaxDepth
	}
	if l.MaxSchemaDepth <= 0 {
		l.MaxSchemaDepth = d.MaxSchemaDepth
	}
	if l.MaxZeroWidth <= 0 {
		l.MaxZeroWidth = d.MaxZeroWidth
	}
	return l
}

func limitf(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrLimit}, a...)...)
}

func malformedf(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrMalformed}, a...)...)
}

// Decoder reads records from a container file. Its methods mirror
// ocf.Decoder's so a call site changes only its constructor.
type Decoder struct {
	r      *bufio.Reader
	lim    Limits
	schema avro.Schema
	meta   map[string][]byte
	codec  string
	sync   [16]byte
	api    avro.API
	zstd   *zstd.Decoder

	dec     *avro.Decoder
	left    int64 // records still to decode in the current block
	records int64
	total   int64
	err     error
	done    bool
}

// NewDecoder reads and checks the header. Nothing past it is read until
// HasNext is called.
func NewDecoder(r io.Reader, lim Limits) (d *Decoder, err error) {
	defer func() {
		if p := recover(); p != nil {
			d, err = nil, malformedf("panic reading header: %v", p)
		}
	}()
	d = &Decoder{r: bufio.NewReaderSize(r, 64<<10), lim: lim.withDefaults()}
	if err := d.readHeader(); err != nil {
		return nil, err
	}
	d.api = avro.Config{
		MaxByteSliceSize:  int(d.lim.MaxValueBytes),
		MaxSliceAllocSize: int(d.lim.MaxItems),
	}.Freeze()
	return d, nil
}

// Schema is the writer's schema from the header.
func (d *Decoder) Schema() avro.Schema { return d.schema }

// Metadata is the header's metadata, avro.schema and avro.codec included.
func (d *Decoder) Metadata() map[string][]byte { return d.meta }

// Codec is the block codec named in the header ("null" when absent).
func (d *Decoder) Codec() string { return d.codec }

// Error is the error that stopped HasNext, or nil at a clean end of file.
func (d *Decoder) Error() error { return d.err }

// Close releases the decompressor. It does not close the underlying reader.
func (d *Decoder) Close() error {
	if d.zstd != nil {
		d.zstd.Close()
		d.zstd = nil
	}
	return nil
}

// HasNext reports whether a record is ready for Decode, reading and checking
// the next block when the current one is spent.
func (d *Decoder) HasNext() bool {
	for d.err == nil && !d.done && d.left <= 0 {
		if err := d.nextBlock(); err != nil {
			d.err = err
		}
	}
	return d.err == nil && d.left > 0
}

// Decode decodes the next record into v. HasNext must have returned true.
func (d *Decoder) Decode(v any) (err error) {
	if d.err != nil {
		return d.err
	}
	if d.left <= 0 {
		return errors.New("avro: Decode called with no record ready")
	}
	defer func() {
		if p := recover(); p != nil {
			err = malformedf("panic decoding record: %v", p)
			d.err = err
		}
	}()
	d.left--
	if err := d.dec.Decode(v); err != nil {
		d.err = fmt.Errorf("avro: decoding record: %w", err)
		return d.err
	}
	return nil
}

// ── header ─────────────────────────────────────────────────────────────

// stream reads the framing with a running byte budget.
type stream struct {
	r      *bufio.Reader
	budget int64 // bytes still allowed; negative means unlimited
	what   string
}

func (s *stream) take(n int64) error {
	if s.budget < 0 {
		return nil
	}
	if n > s.budget {
		return limitf("%s is larger than its limit", s.what)
	}
	s.budget -= n
	return nil
}

func (s *stream) byte() (byte, error) {
	if err := s.take(1); err != nil {
		return 0, err
	}
	b, err := s.r.ReadByte()
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return b, err
}

func (s *stream) long() (int64, error) {
	var u uint64
	for shift := uint(0); ; shift += 7 {
		if shift >= 64 {
			return 0, malformedf("varint in %s is longer than 10 bytes", s.what)
		}
		b, err := s.byte()
		if err != nil {
			return 0, err
		}
		if shift == 63 && b > 1 {
			return 0, malformedf("varint in %s overflows 64 bits", s.what)
		}
		u |= uint64(b&0x7f) << shift
		if b < 0x80 {
			break
		}
	}
	return int64(u>>1) ^ -int64(u&1), nil
}

// bytes reads n bytes, growing the buffer as data arrives rather than
// allocating what the file claims up front.
func (s *stream) bytes(n, max int64) ([]byte, error) {
	if n < 0 {
		return nil, malformedf("negative length in %s", s.what)
	}
	if n > max {
		return nil, limitf("a %d-byte value in %s exceeds %d", n, s.what, max)
	}
	if err := s.take(n); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if _, err := io.CopyN(&buf, s.r, n); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	return buf.Bytes(), nil
}

func (d *Decoder) readHeader() error {
	s := &stream{r: d.r, budget: d.lim.MaxHeaderBytes, what: "the header"}
	var magic [4]byte
	for i := range magic {
		b, err := s.byte()
		if err != nil {
			return malformedf("reading magic: %v", err)
		}
		magic[i] = b
	}
	if magic != [4]byte{'O', 'b', 'j', 1} {
		return malformedf("not an Avro object container file")
	}
	d.meta = map[string][]byte{}
	var entries int64
	for {
		n, err := s.long()
		if err != nil {
			return fmt.Errorf("avro: reading header metadata: %w", err)
		}
		if n == 0 {
			break
		}
		if n < 0 {
			if n == math.MinInt64 {
				return malformedf("header metadata count overflows")
			}
			n = -n
			if size, err := s.long(); err != nil {
				return fmt.Errorf("avro: reading header metadata: %w", err)
			} else if size < 0 {
				return malformedf("negative header metadata block size")
			}
		}
		if n > d.lim.MaxMetaEntries-entries {
			return limitf("header has more than %d metadata entries", d.lim.MaxMetaEntries)
		}
		entries += n
		for i := int64(0); i < n; i++ {
			kl, err := s.long()
			if err != nil {
				return fmt.Errorf("avro: reading header metadata: %w", err)
			}
			k, err := s.bytes(kl, 4096)
			if err != nil {
				return fmt.Errorf("avro: reading header metadata: %w", err)
			}
			vl, err := s.long()
			if err != nil {
				return fmt.Errorf("avro: reading header metadata: %w", err)
			}
			v, err := s.bytes(vl, d.lim.MaxHeaderBytes)
			if err != nil {
				return fmt.Errorf("avro: reading header metadata: %w", err)
			}
			d.meta[string(k)] = v
		}
	}
	for i := range d.sync {
		b, err := s.byte()
		if err != nil {
			return malformedf("reading sync marker: %v", err)
		}
		d.sync[i] = b
	}

	raw, ok := d.meta["avro.schema"]
	if !ok {
		return malformedf("header has no avro.schema")
	}
	if err := jsonDepth(raw, d.lim.MaxSchemaDepth); err != nil {
		return err
	}
	// A cache of its own: the default one is global and keeps every named
	// type it has ever seen, so a stream of files with distinct names would
	// grow it without end.
	schema, err := avro.ParseBytesWithCache(raw, "", &avro.SchemaCache{})
	if err != nil {
		return malformedf("parsing schema: %v", err)
	}
	if err := checkSchema(schema, d.lim, map[avro.Schema]bool{}, 0); err != nil {
		return err
	}
	d.schema = schema

	d.codec = string(d.meta["avro.codec"])
	switch d.codec {
	case "":
		d.codec = "null"
	case "null", "deflate", "snappy", "zstandard":
	default:
		return malformedf("unknown codec %q", d.codec)
	}
	return nil
}

// jsonDepth refuses schema text nested deeper than max, before a recursive
// parser sees it.
func jsonDepth(b []byte, max int) error {
	depth, inStr, esc := 0, false, false
	for _, c := range b {
		switch {
		case inStr:
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
		case c == '"':
			inStr = true
		case c == '{' || c == '[':
			depth++
			if depth > max {
				return limitf("schema nests deeper than %d", max)
			}
		case c == '}' || c == ']':
			depth--
		}
	}
	return nil
}

// checkSchema bounds what the schema alone can make a decoder allocate.
func checkSchema(s avro.Schema, lim Limits, seen map[avro.Schema]bool, depth int) error {
	if depth > lim.MaxSchemaDepth {
		return limitf("schema nests deeper than %d", lim.MaxSchemaDepth)
	}
	if seen[s] {
		return nil
	}
	seen[s] = true
	switch t := s.(type) {
	case *avro.FixedSchema:
		if int64(t.Size()) > lim.MaxValueBytes || t.Size() < 0 {
			return limitf("fixed %s is %d bytes, limit %d", t.FullName(), t.Size(), lim.MaxValueBytes)
		}
	case *avro.RecordSchema:
		for _, f := range t.Fields() {
			if err := checkSchema(f.Type(), lim, seen, depth+1); err != nil {
				return err
			}
		}
	case *avro.ArraySchema:
		return checkSchema(t.Items(), lim, seen, depth+1)
	case *avro.MapSchema:
		return checkSchema(t.Values(), lim, seen, depth+1)
	case *avro.UnionSchema:
		for _, u := range t.Types() {
			if err := checkSchema(u, lim, seen, depth+1); err != nil {
				return err
			}
		}
	case *avro.RefSchema:
		return checkSchema(t.Schema(), lim, seen, depth+1)
	}
	return nil
}

// ── blocks ─────────────────────────────────────────────────────────────

func (d *Decoder) nextBlock() error {
	if _, err := d.r.Peek(1); err == io.EOF {
		d.done = true
		return nil
	} else if err != nil {
		return err
	}
	s := &stream{r: d.r, budget: -1, what: "a block header"}
	count, err := s.long()
	if err != nil {
		return fmt.Errorf("avro: reading block header: %w", err)
	}
	size, err := s.long()
	if err != nil {
		return fmt.Errorf("avro: reading block header: %w", err)
	}
	if count < 0 {
		return malformedf("negative block record count %d", count)
	}
	if count > d.lim.MaxBlockRecords {
		return limitf("block declares %d records, limit %d", count, d.lim.MaxBlockRecords)
	}
	s.what = "a block"
	stored, err := s.bytes(size, d.lim.MaxBlockBytes)
	if err != nil {
		return fmt.Errorf("avro: reading block: %w", err)
	}
	s.what = "a sync marker"
	var sync [16]byte
	for i := range sync {
		if sync[i], err = s.byte(); err != nil {
			return fmt.Errorf("avro: reading block: %w", err)
		}
	}
	if sync != d.sync {
		return malformedf("block sync marker does not match the header")
	}
	if count == 0 {
		return nil
	}
	if d.lim.MaxRecords > 0 && count > d.lim.MaxRecords-d.records {
		return limitf("file has more than %d records", d.lim.MaxRecords)
	}
	data, err := d.decompress(stored)
	if err != nil {
		return err
	}
	if d.lim.MaxTotalBytes > 0 && int64(len(data)) > d.lim.MaxTotalBytes-d.total {
		return limitf("file decompresses to more than %d bytes", d.lim.MaxTotalBytes)
	}
	if err := validateBlock(d.schema, data, count, d.lim); err != nil {
		return err
	}
	d.records += count
	d.total += int64(len(data))
	d.dec = d.api.NewDecoder(d.schema, bytes.NewReader(data))
	d.left = count
	return nil
}

func (d *Decoder) decompress(b []byte) (out []byte, err error) {
	defer func() {
		if p := recover(); p != nil {
			out, err = nil, malformedf("panic decompressing block: %v", p)
		}
	}()
	max := d.lim.MaxBlockBytes
	switch d.codec {
	case "null":
		return b, nil
	case "deflate":
		fr := flate.NewReader(bytes.NewReader(b))
		defer fr.Close()
		out, err := io.ReadAll(io.LimitReader(fr, max+1))
		if err != nil {
			return nil, malformedf("deflate: %v", err)
		}
		if int64(len(out)) > max {
			return nil, limitf("block decompresses to more than %d bytes", max)
		}
		return out, nil
	case "snappy":
		if len(b) < 5 {
			return nil, malformedf("snappy block has no checksum")
		}
		n, err := snappy.DecodedLen(b[:len(b)-4])
		if err != nil {
			return nil, malformedf("snappy: %v", err)
		}
		if int64(n) > max {
			return nil, limitf("block decompresses to more than %d bytes", max)
		}
		out, err := snappy.Decode(nil, b[:len(b)-4])
		if err != nil {
			return nil, malformedf("snappy: %v", err)
		}
		if crc32.ChecksumIEEE(out) != binary.BigEndian.Uint32(b[len(b)-4:]) {
			return nil, malformedf("snappy checksum mismatch")
		}
		return out, nil
	case "zstandard":
		if d.zstd == nil {
			z, err := zstd.NewReader(nil,
				zstd.WithDecoderConcurrency(1),
				zstd.WithDecoderMaxMemory(uint64(max)),
				zstd.WithDecoderMaxWindow(uint64(max)))
			if err != nil {
				return nil, err
			}
			d.zstd = z
		}
		out, err := d.zstd.DecodeAll(b, nil)
		if errors.Is(err, zstd.ErrDecoderSizeExceeded) || errors.Is(err, zstd.ErrWindowSizeExceeded) {
			return nil, limitf("block decompresses to more than %d bytes", max)
		}
		if err != nil {
			return nil, malformedf("zstandard: %v", err)
		}
		if int64(len(out)) > max {
			return nil, limitf("block decompresses to more than %d bytes", max)
		}
		return out, nil
	}
	return nil, malformedf("unknown codec %q", d.codec)
}

// ── datum walk ─────────────────────────────────────────────────────────

// walker checks the binary encoding of datums against a schema without
// building anything. Every loop it runs is bounded by bytes it has read or
// by the zero-width budget, so its own work is proportional to the block.
type walker struct {
	b    []byte
	off  int
	lim  Limits
	zero int64 // zero-width values still allowed in this block
}

func validateBlock(schema avro.Schema, data []byte, count int64, lim Limits) error {
	w := &walker{b: data, lim: lim, zero: lim.MaxZeroWidth}
	for i := int64(0); i < count; i++ {
		start := w.off
		if err := w.datum(schema, 0); err != nil {
			return fmt.Errorf("avro: record %d of block: %w", i, err)
		}
		if w.off == start {
			// A record that encodes to nothing; each one still costs a
			// decode, so it draws on the same budget.
			if w.zero--; w.zero < 0 {
				return limitf("block has more than %d zero-width values", lim.MaxZeroWidth)
			}
		}
	}
	if w.off != len(data) {
		return malformedf("block has %d bytes after its %d records", len(data)-w.off, count)
	}
	return nil
}

func (w *walker) long() (int64, error) {
	var u uint64
	for shift := uint(0); ; shift += 7 {
		if shift >= 64 {
			return 0, malformedf("varint longer than 10 bytes")
		}
		if w.off >= len(w.b) {
			return 0, malformedf("truncated varint")
		}
		b := w.b[w.off]
		w.off++
		if shift == 63 && b > 1 {
			return 0, malformedf("varint overflows 64 bits")
		}
		u |= uint64(b&0x7f) << shift
		if b < 0x80 {
			break
		}
	}
	return int64(u>>1) ^ -int64(u&1), nil
}

func (w *walker) int32() (int64, error) {
	start := w.off
	v, err := w.long()
	if err != nil {
		return 0, err
	}
	if w.off-start > 5 || v < math.MinInt32 || v > math.MaxInt32 {
		return 0, malformedf("int value out of range")
	}
	return v, nil
}

func (w *walker) skip(n int64) error {
	if n < 0 || n > int64(len(w.b)-w.off) {
		return malformedf("value runs past the end of the block")
	}
	w.off += int(n)
	return nil
}

func (w *walker) length() error {
	n, err := w.long()
	if err != nil {
		return err
	}
	if n < 0 {
		return malformedf("negative string or bytes length")
	}
	if n > w.lim.MaxValueBytes {
		return limitf("a %d-byte value exceeds %d", n, w.lim.MaxValueBytes)
	}
	return w.skip(n)
}

func (w *walker) zeroWidth() error {
	if w.zero--; w.zero < 0 {
		return limitf("block has more than %d zero-width values", w.lim.MaxZeroWidth)
	}
	return nil
}

func (w *walker) datum(s avro.Schema, depth int) error {
	if depth > w.lim.MaxDepth {
		return limitf("value nests deeper than %d", w.lim.MaxDepth)
	}
	switch t := s.(type) {
	case *avro.NullSchema:
		return w.zeroWidth()
	case *avro.PrimitiveSchema:
		switch t.Type() {
		case avro.Boolean:
			if w.off >= len(w.b) {
				return malformedf("truncated boolean")
			}
			if w.b[w.off] > 1 {
				return malformedf("boolean byte is %d", w.b[w.off])
			}
			w.off++
			return nil
		case avro.Int:
			_, err := w.int32()
			return err
		case avro.Long:
			_, err := w.long()
			return err
		case avro.Float:
			return w.skip(4)
		case avro.Double:
			return w.skip(8)
		case avro.String, avro.Bytes:
			return w.length()
		}
		return malformedf("unsupported primitive %s", t.Type())
	case *avro.FixedSchema:
		if t.Size() == 0 {
			return w.zeroWidth()
		}
		return w.skip(int64(t.Size()))
	case *avro.EnumSchema:
		i, err := w.int32()
		if err != nil {
			return err
		}
		if i < 0 || i >= int64(len(t.Symbols())) {
			return malformedf("enum index %d out of range", i)
		}
		return nil
	case *avro.RecordSchema:
		if len(t.Fields()) == 0 {
			return w.zeroWidth()
		}
		for _, f := range t.Fields() {
			if err := w.datum(f.Type(), depth+1); err != nil {
				return fmt.Errorf("field %s: %w", f.Name(), err)
			}
		}
		return nil
	case *avro.RefSchema:
		return w.datum(t.Schema(), depth+1)
	case *avro.UnionSchema:
		i, err := w.long()
		if err != nil {
			return err
		}
		if i < 0 || i >= int64(len(t.Types())) {
			return malformedf("union branch %d out of range", i)
		}
		return w.datum(t.Types()[i], depth+1)
	case *avro.ArraySchema:
		return w.collection(t.Items(), false, depth)
	case *avro.MapSchema:
		return w.collection(t.Values(), true, depth)
	}
	return malformedf("unsupported schema type %s", s.Type())
}

// collection walks the blocks of an array or map. These are the loops the
// advisories are about, so each count is checked before it is iterated:
// MinInt64 is refused rather than negated, the sum across blocks is bounded
// before it is added, and an explicit block size must match the bytes the
// items actually occupy (hamba's skip path trusts it).
func (w *walker) collection(items avro.Schema, isMap bool, depth int) error {
	var total int64
	for {
		n, err := w.long()
		if err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		size := int64(-1)
		if n < 0 {
			if n == math.MinInt64 {
				return malformedf("collection block count overflows")
			}
			n = -n
			if size, err = w.long(); err != nil {
				return err
			}
			if size < 0 || size > int64(len(w.b)-w.off) {
				return malformedf("collection block size %d is out of range", size)
			}
		}
		if n > w.lim.MaxItems-total {
			return limitf("collection has more than %d items", w.lim.MaxItems)
		}
		total += n
		start := w.off
		for i := int64(0); i < n; i++ {
			if isMap {
				if err := w.length(); err != nil {
					return err
				}
			}
			if err := w.datum(items, depth+1); err != nil {
				return err
			}
		}
		if size >= 0 && int64(w.off-start) != size {
			return malformedf("collection block size %d does not match its %d bytes of items", size, w.off-start)
		}
	}
}
