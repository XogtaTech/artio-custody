// Package pgcopy decodes PostgreSQL binary COPY streams to Parquet — the
// snapshot fast path for Postgres. COPY (query) TO STDOUT (FORMAT binary)
// is a single server-side statement: one consistent snapshot, no cursor
// overhead, protocol-level bulk read. The binary format is documented in
// the PostgreSQL manual (COPY, "Binary Format"); this decoder implements
// the subset of types pullparq maps, and errors clearly on the rest.
//
// Type mapping (raw-extract conservative, matching sql mode's philosophy):
//   INT2/INT4/INT8      -> int16/int32/int64
//   FLOAT4/FLOAT8       -> float32/float64
//   BOOL                -> bool
//   TEXT/VARCHAR/BPCHAR -> string
//   NUMERIC             -> exact string (base-10000 digits decoded)
//   DATE/TIMESTAMP(TZ)  -> string (no timezone reinterpretation)
//   UUID                -> canonical string
//   BYTEA               -> binary
package pgcopy

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"time"

	"github.com/apache/arrow-go/v18/arrow"
	"github.com/apache/arrow-go/v18/arrow/array"
	"github.com/apache/arrow-go/v18/arrow/memory"
	"github.com/apache/arrow-go/v18/parquet"
	"github.com/apache/arrow-go/v18/parquet/compress"
	"github.com/apache/arrow-go/v18/parquet/pqarrow"

	"github.com/xogtatech/pullparq/internal/manifest"
)

// Column describes one result column: its name and PG type name (from the
// LIMIT-0 preflight's DatabaseTypeName), which drives decoding.
type Column struct {
	Name   string
	PGType string // upper-case, e.g. INT4, NUMERIC, TEXT
}

type kind int

const (
	kInt16 kind = iota
	kInt32
	kInt64
	kFloat32
	kFloat64
	kBool
	kString  // already-UTF-8 payloads
	kNumeric // base-10000 decode -> string
	kDate    // int32 days since 2000-01-01 -> "YYYY-MM-DD"
	kTime    // int64 micros since midnight -> "HH:MM:SS.ffffff"
	kTimestamp
	kTimestampTZ
	kUUID
	kBinary
)

func classify(pgType string) (kind, error) {
	switch strings.ToUpper(pgType) {
	case "INT2", "SMALLINT":
		return kInt16, nil
	case "INT4", "INTEGER", "INT":
		return kInt32, nil
	case "INT8", "BIGINT":
		return kInt64, nil
	case "FLOAT4", "REAL":
		return kFloat32, nil
	case "FLOAT8", "DOUBLE PRECISION":
		return kFloat64, nil
	case "BOOL", "BOOLEAN":
		return kBool, nil
	case "TEXT", "VARCHAR", "BPCHAR", "CHAR", "NAME", "JSON", "JSONB", "XML":
		return kString, nil
	case "NUMERIC", "DECIMAL":
		return kNumeric, nil
	case "DATE":
		return kDate, nil
	case "TIME":
		return kTime, nil
	case "TIMESTAMP":
		return kTimestamp, nil
	case "TIMESTAMPTZ":
		return kTimestampTZ, nil
	case "UUID":
		return kUUID, nil
	case "BYTEA":
		return kBinary, nil
	default:
		return 0, fmt.Errorf("unsupported PG type %q for binary snapshot (extract it with ::text in the query, or use sql mode)", pgType)
	}
}

func arrowType(k kind) arrow.DataType {
	switch k {
	case kInt16:
		return arrow.PrimitiveTypes.Int16
	case kInt32:
		return arrow.PrimitiveTypes.Int32
	case kInt64:
		return arrow.PrimitiveTypes.Int64
	case kFloat32:
		return arrow.PrimitiveTypes.Float32
	case kFloat64:
		return arrow.PrimitiveTypes.Float64
	case kBool:
		return arrow.FixedWidthTypes.Boolean
	case kBinary:
		return arrow.BinaryTypes.Binary
	default:
		return arrow.BinaryTypes.String
	}
}

// Decode consumes a binary COPY stream and writes Parquet to outPath.
// Returns rows written and the manifest field list.
func Decode(r io.Reader, cols []Column, outPath string, batchSize int) (int, []manifest.Field, error) {
	if batchSize <= 0 {
		batchSize = 10000
	}
	kinds := make([]kind, len(cols))
	afields := make([]arrow.Field, len(cols))
	mfields := make([]manifest.Field, len(cols))
	for i, c := range cols {
		k, err := classify(c.PGType)
		if err != nil {
			return 0, nil, fmt.Errorf("column %s: %w", c.Name, err)
		}
		kinds[i] = k
		afields[i] = arrow.Field{Name: c.Name, Type: arrowType(k), Nullable: true}
		mfields[i] = manifest.Field{Name: c.Name, Type: strings.ToLower(c.PGType), Nullable: true}
	}
	schema := arrow.NewSchema(afields, nil)

	out, err := os.Create(outPath)
	if err != nil {
		return 0, nil, err
	}
	defer out.Close()
	props := parquet.NewWriterProperties(parquet.WithCompression(compress.Codecs.Snappy))
	fw, err := pqarrow.NewFileWriter(schema, out, props, pqarrow.DefaultWriterProps())
	if err != nil {
		return 0, nil, fmt.Errorf("parquet writer: %w", err)
	}
	rb := array.NewRecordBuilder(memory.NewGoAllocator(), schema)
	defer rb.Release()

	br := bufio.NewReaderSize(r, 1<<20)
	if err := readHeader(br); err != nil {
		return 0, nil, err
	}

	total, pending := 0, 0
	flush := func() error {
		if pending == 0 {
			return nil
		}
		rec := rb.NewRecord()
		defer rec.Release()
		pending = 0
		return fw.Write(rec)
	}

	fieldBuf := make([]byte, 0, 64*1024)
	for {
		nf, err := readInt16(br)
		if err != nil {
			_ = fw.Close()
			return total, mfields, fmt.Errorf("tuple header: %w", err)
		}
		if nf == -1 { // trailer
			break
		}
		if int(nf) != len(cols) {
			_ = fw.Close()
			return total, mfields, fmt.Errorf("tuple has %d fields, expected %d", nf, len(cols))
		}
		for i := 0; i < len(cols); i++ {
			ln, err := readInt32(br)
			if err != nil {
				_ = fw.Close()
				return total, mfields, fmt.Errorf("field length: %w", err)
			}
			b := rb.Field(i)
			if ln == -1 {
				b.AppendNull()
				continue
			}
			if cap(fieldBuf) < int(ln) {
				fieldBuf = make([]byte, ln)
			}
			buf := fieldBuf[:ln]
			if _, err := io.ReadFull(br, buf); err != nil {
				_ = fw.Close()
				return total, mfields, fmt.Errorf("field bytes: %w", err)
			}
			if err := appendValue(b, kinds[i], buf); err != nil {
				_ = fw.Close()
				return total, mfields, fmt.Errorf("row %d column %s: %w", total+1, cols[i].Name, err)
			}
		}
		total++
		pending++
		if pending >= batchSize {
			if err := flush(); err != nil {
				_ = fw.Close()
				return total, mfields, fmt.Errorf("write batch: %w", err)
			}
		}
	}
	if err := flush(); err != nil {
		_ = fw.Close()
		return total, mfields, fmt.Errorf("write final batch: %w", err)
	}
	if err := fw.Close(); err != nil {
		return total, mfields, fmt.Errorf("close parquet: %w", err)
	}
	return total, mfields, nil
}

// ── protocol framing ──────────────────────────────────────────────────

var signature = []byte("PGCOPY\n\xff\r\n\x00")

func readHeader(r io.Reader) error {
	sig := make([]byte, 11)
	if _, err := io.ReadFull(r, sig); err != nil {
		return fmt.Errorf("copy signature: %w", err)
	}
	for i := range signature {
		if sig[i] != signature[i] {
			return fmt.Errorf("not a PG binary COPY stream (bad signature)")
		}
	}
	flags, err := readInt32(r)
	if err != nil {
		return err
	}
	if flags&(1<<16) != 0 {
		return fmt.Errorf("COPY stream has OIDs (unsupported)")
	}
	extLen, err := readInt32(r)
	if err != nil {
		return err
	}
	if extLen > 0 {
		if _, err := io.CopyN(io.Discard, r, int64(extLen)); err != nil {
			return err
		}
	}
	return nil
}

func readInt16(r io.Reader) (int16, error) {
	var b [2]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return int16(binary.BigEndian.Uint16(b[:])), nil
}

func readInt32(r io.Reader) (int32, error) {
	var b [4]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, err
	}
	return int32(binary.BigEndian.Uint32(b[:])), nil
}

// ── value decoding ────────────────────────────────────────────────────

var pgEpoch = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)

func appendValue(b array.Builder, k kind, v []byte) error {
	switch k {
	case kInt16:
		if len(v) != 2 {
			return fmt.Errorf("int2 length %d", len(v))
		}
		b.(*array.Int16Builder).Append(int16(binary.BigEndian.Uint16(v)))
	case kInt32:
		if len(v) != 4 {
			return fmt.Errorf("int4 length %d", len(v))
		}
		b.(*array.Int32Builder).Append(int32(binary.BigEndian.Uint32(v)))
	case kInt64:
		if len(v) != 8 {
			return fmt.Errorf("int8 length %d", len(v))
		}
		b.(*array.Int64Builder).Append(int64(binary.BigEndian.Uint64(v)))
	case kFloat32:
		if len(v) != 4 {
			return fmt.Errorf("float4 length %d", len(v))
		}
		b.(*array.Float32Builder).Append(math.Float32frombits(binary.BigEndian.Uint32(v)))
	case kFloat64:
		if len(v) != 8 {
			return fmt.Errorf("float8 length %d", len(v))
		}
		b.(*array.Float64Builder).Append(math.Float64frombits(binary.BigEndian.Uint64(v)))
	case kBool:
		if len(v) != 1 {
			return fmt.Errorf("bool length %d", len(v))
		}
		b.(*array.BooleanBuilder).Append(v[0] != 0)
	case kString:
		b.(*array.StringBuilder).Append(string(v))
	case kBinary:
		b.(*array.BinaryBuilder).Append(v)
	case kNumeric:
		s, err := decodeNumeric(v)
		if err != nil {
			return err
		}
		b.(*array.StringBuilder).Append(s)
	case kDate:
		if len(v) != 4 {
			return fmt.Errorf("date length %d", len(v))
		}
		days := int32(binary.BigEndian.Uint32(v))
		b.(*array.StringBuilder).Append(pgEpoch.AddDate(0, 0, int(days)).Format("2006-01-02"))
	case kTime:
		if len(v) != 8 {
			return fmt.Errorf("time length %d", len(v))
		}
		us := int64(binary.BigEndian.Uint64(v))
		b.(*array.StringBuilder).Append(time.UnixMicro(us).UTC().Format("15:04:05.000000"))
	case kTimestamp, kTimestampTZ:
		if len(v) != 8 {
			return fmt.Errorf("timestamp length %d", len(v))
		}
		us := int64(binary.BigEndian.Uint64(v))
		t := pgEpoch.Add(time.Duration(us) * time.Microsecond)
		b.(*array.StringBuilder).Append(t.Format("2006-01-02 15:04:05.000000"))
	case kUUID:
		if len(v) != 16 {
			return fmt.Errorf("uuid length %d", len(v))
		}
		b.(*array.StringBuilder).Append(fmt.Sprintf("%x-%x-%x-%x-%x", v[0:4], v[4:6], v[6:8], v[8:10], v[10:16]))
	default:
		return fmt.Errorf("unhandled kind %d", k)
	}
	return nil
}

// decodeNumeric converts PG's base-10000 numeric wire format to its exact
// decimal string: int16 ndigits, weight, sign, dscale, then ndigits int16
// base-10000 digit groups. weight is the base-10000 exponent of the first
// group (0 = ones group).
func decodeNumeric(v []byte) (string, error) {
	if len(v) < 8 {
		return "", fmt.Errorf("numeric header length %d", len(v))
	}
	nd := int(int16(binary.BigEndian.Uint16(v[0:2])))
	weight := int(int16(binary.BigEndian.Uint16(v[2:4])))
	sign := binary.BigEndian.Uint16(v[4:6])
	dscale := int(int16(binary.BigEndian.Uint16(v[6:8])))
	if len(v) != 8+2*nd {
		return "", fmt.Errorf("numeric length %d for %d digits", len(v), nd)
	}
	switch sign {
	case 0x0000, 0x4000: // ok
	case 0xC000:
		return "NaN", nil
	default:
		return "", fmt.Errorf("numeric sign 0x%04X", sign)
	}
	digits := make([]int, nd)
	for i := 0; i < nd; i++ {
		digits[i] = int(binary.BigEndian.Uint16(v[8+2*i : 10+2*i]))
	}

	var sb strings.Builder
	if sign == 0x4000 {
		sb.WriteByte('-')
	}
	// Integer part: groups with base-10000 exponent weight..0.
	if weight < 0 {
		sb.WriteByte('0')
	} else {
		for gi := 0; gi <= weight; gi++ {
			d := 0
			if gi < nd {
				d = digits[gi]
			}
			if gi == 0 {
				fmt.Fprintf(&sb, "%d", d)
			} else {
				fmt.Fprintf(&sb, "%04d", d)
			}
		}
	}
	// Fraction: dscale decimal digits from the groups after weight.
	if dscale > 0 {
		sb.WriteByte('.')
		frac := make([]byte, 0, dscale+4)
		gi := weight + 1
		if gi < 0 {
			// leading zero groups between the point and the first digit group
			for z := gi; z < 0 && len(frac) < dscale; z++ {
				frac = append(frac, '0', '0', '0', '0')
			}
			gi = 0
		}
		for ; gi < nd && len(frac) < dscale; gi++ {
			frac = append(frac, []byte(fmt.Sprintf("%04d", digits[gi]))...)
		}
		for len(frac) < dscale {
			frac = append(frac, '0')
		}
		sb.Write(frac[:dscale])
	}
	return sb.String(), nil
}
