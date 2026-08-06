package fileio

import (
	"fmt"
	"io"

	"github.com/hamba/avro/v2"
	"github.com/hamba/avro/v2/ocf"
)

// avroColumnReader streams one string/bytes column out of an Avro OCF stream.
type avroColumnReader struct {
	dec    *ocf.Decoder
	keyCol string
}

// OpenAvroColumn opens a column reader over an Avro object-container stream.
func OpenAvroColumn(r io.Reader, column string) (cr ColumnReader, err error) {
	defer func() {
		if p := recover(); p != nil {
			cr, err = nil, malformed("avro panic while opening", fmt.Errorf("%v", p))
		}
	}()

	dec, derr := ocf.NewDecoder(r)
	if derr != nil {
		return nil, malformed("opening avro", derr)
	}
	if err := requireAvroStringField(dec.Schema(), column); err != nil {
		return nil, err
	}
	return &avroColumnReader{dec: dec, keyCol: column}, nil
}

func (ar *avroColumnReader) Read(dst [][]byte, max int) (out [][]byte, err error) {
	defer func() {
		if p := recover(); p != nil {
			out, err = dst, malformed("avro panic while reading", fmt.Errorf("%v", p))
		}
	}()

	for len(dst) < max {
		if !ar.dec.HasNext() {
			if derr := ar.dec.Error(); derr != nil && derr != io.EOF {
				return dst, malformed("reading avro", derr)
			}
			return dst, io.EOF
		}
		rec := map[string]any{}
		if derr := ar.dec.Decode(&rec); derr != nil {
			return dst, malformed("decoding avro record", derr)
		}
		b, cerr := avroCellBytes(rec, ar.keyCol)
		if cerr != nil {
			return dst, cerr
		}
		dst = append(dst, b)
	}
	return dst, nil
}

func (ar *avroColumnReader) Close() error { return nil }

// TransformAvro streams in to out, replacing the value of keyCol with fn's output
// and renaming that column to newName. Every other column passes through. Memory
// is O(batchRows).
func TransformAvro(in io.Reader, out io.Writer, keyCol, newName string, batchRows int, fn BatchFunc) (st Stats, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = malformed("avro panic during transform", fmt.Errorf("%v", p))
		}
	}()
	if batchRows <= 0 {
		batchRows = DefaultBatchRows
	}

	dec, derr := ocf.NewDecoder(in)
	if derr != nil {
		return st, malformed("opening avro", derr)
	}
	inSchema := dec.Schema()
	if err := requireAvroStringField(inSchema, keyCol); err != nil {
		return st, err
	}
	outSchema, oerr := renamedAvroSchema(inSchema, keyCol, newName)
	if oerr != nil {
		return st, oerr
	}

	enc, eerr := ocf.NewEncoderWithSchema(outSchema, out)
	if eerr != nil {
		return st, fmt.Errorf("fileio: creating avro encoder: %w", eerr)
	}

	recs := make([]map[string]any, 0, batchRows)
	vals := make([][]byte, 0, batchRows)
	for {
		recs, vals = recs[:0], vals[:0]
		for len(recs) < batchRows && dec.HasNext() {
			rec := map[string]any{}
			if derr := dec.Decode(&rec); derr != nil {
				return st, malformed("decoding avro record", derr)
			}
			b, cerr := avroCellBytes(rec, keyCol)
			if cerr != nil {
				return st, cerr
			}
			recs = append(recs, rec)
			vals = append(vals, b)
		}
		if len(recs) == 0 {
			break
		}
		repl, ferr := fn(st.Batches, vals)
		if ferr != nil {
			return st, ferr
		}
		if len(repl) != len(vals) {
			return st, fmt.Errorf("fileio: transform fn returned %d values for %d rows", len(repl), len(vals))
		}
		for i, rec := range recs {
			delete(rec, keyCol)
			// A null PAN stays absent/null; a present one becomes the token.
			if vals[i] != nil {
				rec[newName] = repl[i]
			} else {
				rec[newName] = nil
			}
			if eerr := enc.Encode(rec); eerr != nil {
				return st, fmt.Errorf("fileio: encoding avro: %w", eerr)
			}
		}
		st.Rows += int64(len(recs))
		st.Batches++
	}
	if derr := dec.Error(); derr != nil && derr != io.EOF {
		return st, malformed("reading avro", derr)
	}
	if ferr := enc.Flush(); ferr != nil {
		return st, fmt.Errorf("fileio: flushing avro: %w", ferr)
	}
	if cerr := enc.Close(); cerr != nil {
		return st, fmt.Errorf("fileio: finalising avro: %w", cerr)
	}
	return st, nil
}

// ---- avro helpers ---------------------------------------------------------

// requireAvroStringField enforces that the schema is a record with a plain
// (non-union) string or bytes column of the given name. The key column is the
// one that carries a PAN or token, so it must be unambiguous — a union there is
// refused rather than unwrapped by guesswork.
func requireAvroStringField(s avro.Schema, name string) error {
	rec, ok := s.(*avro.RecordSchema)
	if !ok {
		return fmt.Errorf("%w: top-level avro schema is %s, not a record", ErrMalformed, s.Type())
	}
	for _, f := range rec.Fields() {
		if f.Name() == name {
			switch f.Type().Type() {
			case avro.String, avro.Bytes:
				return nil
			default:
				return fmt.Errorf("%w: %q is avro %s", ErrColumnType, name, f.Type().Type())
			}
		}
	}
	return fmt.Errorf("%w: %q", ErrColumnMissing, name)
}

// avroCellBytes extracts the key column's bytes from a decoded record, bounded,
// nil for an absent/null cell. No cell content ever reaches an error.
func avroCellBytes(rec map[string]any, name string) ([]byte, error) {
	raw, ok := rec[name]
	if !ok || raw == nil {
		return nil, nil
	}
	var b []byte
	switch v := raw.(type) {
	case string:
		b = []byte(v)
	case []byte:
		b = v
	default:
		return nil, fmt.Errorf("%w: %q decoded as %T", ErrColumnType, name, raw)
	}
	if len(b) > MaxCellBytes {
		return nil, fmt.Errorf("%w: a cell is %d bytes, ceiling is %d", ErrMalformed, len(b), MaxCellBytes)
	}
	return b, nil
}

// renamedAvroSchema builds the output record: every field verbatim, except the
// key column renamed to newName and typed as a plain string (a token).
func renamedAvroSchema(s avro.Schema, keyCol, newName string) (avro.Schema, error) {
	rec, ok := s.(*avro.RecordSchema)
	if !ok {
		return nil, fmt.Errorf("%w: top-level avro schema is not a record", ErrMalformed)
	}
	for _, f := range rec.Fields() {
		if f.Name() == newName && f.Name() != keyCol {
			return nil, fmt.Errorf("%w: output column %q already exists", ErrMalformed, newName)
		}
	}
	var fields []*avro.Field
	for _, f := range rec.Fields() {
		if f.Name() == keyCol {
			nf, err := avro.NewField(newName, avro.NewPrimitiveSchema(avro.String, nil))
			if err != nil {
				return nil, fmt.Errorf("fileio: building output field: %w", err)
			}
			fields = append(fields, nf)
			continue
		}
		nf, err := avro.NewField(f.Name(), f.Type())
		if err != nil {
			return nil, fmt.Errorf("fileio: rebuilding field %q: %w", f.Name(), err)
		}
		fields = append(fields, nf)
	}
	out, err := avro.NewRecordSchema(rec.Name(), rec.Namespace(), fields)
	if err != nil {
		return nil, fmt.Errorf("fileio: building output schema: %w", err)
	}
	return out, nil
}
