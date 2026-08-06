package fileio

import (
	"fmt"
	"io"

	"github.com/parquet-go/parquet-go"
)

// parquetColumnReader streams one string/bytes column out of a parquet file.
type parquetColumnReader struct {
	rows   *parquet.Reader
	colIdx int
	buf    []parquet.Row
	pos    int
	n      int
	closed bool
}

// OpenParquetColumn opens a column reader over a parquet file. The file is read
// through r, which must support random access — parquet's footer lives at the
// end. size is the file length.
func OpenParquetColumn(r io.ReaderAt, size int64, column string) (cr ColumnReader, err error) {
	defer func() {
		// parquet-go should return errors, not panic, but this file is hostile
		// by assumption and a panic here must not take the process down.
		if p := recover(); p != nil {
			cr, err = nil, malformed("parquet panic while opening", fmt.Errorf("%v", p))
		}
	}()

	f, err := parquet.OpenFile(r, size)
	if err != nil {
		return nil, malformed("opening parquet", err)
	}
	idx, err := flatColumnIndex(f.Schema(), column)
	if err != nil {
		return nil, err
	}
	return &parquetColumnReader{
		rows:   parquet.NewReader(f),
		colIdx: idx,
		buf:    make([]parquet.Row, 1024),
	}, nil
}

func (pr *parquetColumnReader) Read(dst [][]byte, max int) (out [][]byte, err error) {
	defer func() {
		if p := recover(); p != nil {
			out, err = dst, malformed("parquet panic while reading", fmt.Errorf("%v", p))
		}
	}()

	for len(dst) < max {
		if pr.pos >= pr.n {
			if pr.closed {
				return dst, io.EOF
			}
			n, rerr := pr.rows.ReadRows(pr.buf)
			pr.n, pr.pos = n, 0
			if rerr == io.EOF {
				pr.closed = true
			} else if rerr != nil {
				return dst, malformed("reading parquet rows", rerr)
			}
			if n == 0 {
				if pr.closed {
					return dst, io.EOF
				}
				continue
			}
		}
		row := pr.buf[pr.pos]
		pr.pos++
		b, cerr := cellBytes(row, pr.colIdx)
		if cerr != nil {
			return dst, cerr
		}
		dst = append(dst, b)
	}
	return dst, nil
}

func (pr *parquetColumnReader) Close() error {
	if pr.rows != nil {
		return pr.rows.Close()
	}
	return nil
}

// TransformParquet streams in to out, replacing the value of keyCol with fn's
// output and renaming that column to newName. Every other column passes through
// with its type and value intact. Memory is O(batchRows).
func TransformParquet(in io.ReaderAt, size int64, out io.Writer, keyCol, newName string, batchRows int, fn BatchFunc) (st Stats, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = malformed("parquet panic during transform", fmt.Errorf("%v", p))
		}
	}()
	if batchRows <= 0 {
		batchRows = DefaultBatchRows
	}

	f, oerr := parquet.OpenFile(in, size)
	if oerr != nil {
		return st, malformed("opening parquet", oerr)
	}
	inSchema := f.Schema()
	fields := inSchema.Fields()
	if err := requireFlat(fields); err != nil {
		return st, err
	}
	keyIdx, kerr := flatColumnIndex(inSchema, keyCol)
	if kerr != nil {
		return st, kerr
	}

	// The key column renamed to newName must not collide with a column that is
	// already there — that would silently drop data.
	for i, f := range fields {
		if i != keyIdx && f.Name() == newName {
			return st, fmt.Errorf("%w: output column %q already exists", ErrMalformed, newName)
		}
	}

	// Build the output schema: same leaves, the key column renamed to newName and
	// forced to a UTF-8 string (a token is 16 hex chars). parquet.Group is a map
	// so NewSchema orders columns by name — build an output->input column mapping
	// so rows are emitted in the writer's column order, not the input's.
	outSchema := renamedStringSchema(fields, keyIdx, newName)
	outFields := outSchema.Fields()
	inByName := make(map[string]int, len(fields))
	for i, f := range fields {
		inByName[f.Name()] = i
	}
	mapping := make([]int, len(outFields))
	keyOutIdx := -1
	for j, of := range outFields {
		if of.Name() == newName {
			mapping[j], keyOutIdx = keyIdx, j
		} else {
			mapping[j] = inByName[of.Name()]
		}
	}
	w := parquet.NewWriter(out, outSchema)

	src := make([]parquet.Row, batchRows)
	rows := parquet.NewReader(f)
	defer rows.Close()

	vals := make([][]byte, 0, batchRows)
	outRows := make([]parquet.Row, 0, batchRows)

	for {
		n, rerr := rows.ReadRows(src)
		if n > 0 {
			batch := src[:n]
			vals = vals[:0]
			for i := range batch {
				b, cerr := cellBytes(batch[i], keyIdx)
				if cerr != nil {
					return st, cerr
				}
				vals = append(vals, b)
			}
			repl, ferr := fn(st.Batches, vals)
			if ferr != nil {
				return st, ferr
			}
			if len(repl) != len(vals) {
				return st, fmt.Errorf("fileio: transform fn returned %d values for %d rows", len(repl), len(vals))
			}
			outRows = outRows[:0]
			for i := range batch {
				outRows = append(outRows, buildOutRow(batch[i], mapping, keyOutIdx, repl[i]))
			}
			if _, werr := w.WriteRows(outRows); werr != nil {
				return st, fmt.Errorf("fileio: writing parquet: %w", werr)
			}
			st.Rows += int64(n)
			st.Batches++
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return st, malformed("reading parquet rows", rerr)
		}
	}
	if cerr := w.Close(); cerr != nil {
		return st, fmt.Errorf("fileio: finalising parquet: %w", cerr)
	}
	return st, nil
}

// ---- parquet helpers ------------------------------------------------------

// flatColumnIndex finds a leaf column by name and returns its column index,
// enforcing that it can hold a PAN or token (a byte-array column).
func flatColumnIndex(s *parquet.Schema, name string) (int, error) {
	fields := s.Fields()
	for i, f := range fields {
		if f.Name() == name {
			if !f.Leaf() {
				return 0, fmt.Errorf("%w: %q is a group, not a scalar", ErrColumnType, name)
			}
			switch f.Type().Kind() {
			case parquet.ByteArray, parquet.FixedLenByteArray:
				return i, nil
			default:
				return 0, fmt.Errorf("%w: %q is %s", ErrColumnType, name, f.Type().Kind())
			}
		}
	}
	return 0, fmt.Errorf("%w: %q", ErrColumnMissing, name)
}

// requireFlat rejects any schema that is not a flat list of scalar columns.
// Nested groups and repeated fields are refused rather than parsed — every type
// accepted is more decoder to attack.
func requireFlat(fields []parquet.Field) error {
	for _, f := range fields {
		if !f.Leaf() {
			return fmt.Errorf("%w: nested column %q", ErrMalformed, f.Name())
		}
		if f.Repeated() {
			return fmt.Errorf("%w: repeated column %q", ErrMalformed, f.Name())
		}
	}
	return nil
}

// cellBytes returns the byte content of a flat row's column, bounded. It returns
// nil for a null cell. No cell content is ever placed in an error.
func cellBytes(row parquet.Row, col int) ([]byte, error) {
	if col >= len(row) {
		return nil, fmt.Errorf("%w: row has %d columns, need index %d", ErrMalformed, len(row), col)
	}
	v := row[col]
	if v.IsNull() {
		return nil, nil
	}
	b := v.ByteArray()
	if len(b) > MaxCellBytes {
		return nil, fmt.Errorf("%w: a cell is %d bytes, ceiling is %d", ErrMalformed, len(b), MaxCellBytes)
	}
	return b, nil
}

// buildOutRow assembles one output row in the output schema's column order.
// mapping[j] is the input column for output column j; keyOutIdx is the output
// column that carries the token. Passthrough values keep their content and
// null-ness and are re-stamped with the output column index; the key column
// becomes the token string (or stays null if the PAN was null).
func buildOutRow(inRow parquet.Row, mapping []int, keyOutIdx int, token string) parquet.Row {
	out := make(parquet.Row, len(mapping))
	for j, inCol := range mapping {
		old := inRow[inCol]
		rep, def := int(old.RepetitionLevel()), int(old.DefinitionLevel())
		if j == keyOutIdx {
			if old.IsNull() {
				out[j] = parquet.ByteArrayValue(nil).Level(rep, def, j)
			} else {
				out[j] = parquet.ByteArrayValue([]byte(token)).Level(rep, def, j)
			}
			continue
		}
		out[j] = old.Level(rep, def, j)
	}
	return out
}

// renamedStringSchema builds an output schema with the same leaves in order, the
// key column renamed and typed as a UTF-8 string.
func renamedStringSchema(fields []parquet.Field, keyIdx int, newName string) *parquet.Schema {
	g := parquet.Group{}
	for i, f := range fields {
		name := f.Name()
		var node parquet.Node
		if i == keyIdx {
			name = newName
			node = parquet.String()
		} else {
			node = parquet.Leaf(f.Type())
		}
		if f.Optional() {
			node = parquet.Optional(node)
		}
		g[name] = node
	}
	return parquet.NewSchema("root", g)
}
