// Package sqlextract is pullparq's driver-agnostic SQL-to-Parquet engine:
// given an opened *sql.DB and a query, it streams rows into Parquet in
// bounded-memory batches and reports the result-set schema for the
// manifest. Driver specifics (connection strings, driver import) live in
// cmd; this engine works for any database/sql driver, which is how the
// non-DB2 engines will slot in later.
//
// Raw-extract philosophy: no transformations. Types map conservatively —
// integers and floats to their Arrow equivalents; DECIMAL, DATE, TIME and
// TIMESTAMP to strings (exact textual fidelity, no precision or timezone
// reinterpretation); BLOB to binary. Anything unrecognized: string.
package sqlextract

import (
	"database/sql"
	"fmt"
	"os"
	"strings"

	"github.com/apache/arrow-go/v18/arrow"
	"github.com/apache/arrow-go/v18/arrow/array"
	"github.com/apache/arrow-go/v18/arrow/memory"
	"github.com/apache/arrow-go/v18/parquet"
	"github.com/apache/arrow-go/v18/parquet/compress"
	"github.com/apache/arrow-go/v18/parquet/pqarrow"

	"github.com/xogtatech/pullparq/internal/manifest"
)

// colKind routes scanning and appending per column.
type colKind int

const (
	kindInt16 colKind = iota
	kindInt32
	kindInt64
	kindFloat32
	kindFloat64
	kindString
	kindBinary
)

type column struct {
	name string
	kind colKind
	desc string // manifest type descriptor, e.g. "decimal(9,2)"
	null bool
}

// Extract runs query against db and writes the result to outPath as
// Parquet (Snappy). Returns row count and the manifest field list.
func Extract(db *sql.DB, query, outPath string, batchSize int) (int, []manifest.Field, error) {
	rows, err := db.Query(query)
	if err != nil {
		return 0, nil, fmt.Errorf("query: %w", err)
	}
	defer rows.Close()
	return writeRows(rows, outPath, batchSize)
}

// writeRows streams an opened result set to a Parquet file. Shared by the
// serial path and every parallel worker (each worker owns its rows, its
// builder and its part file — no shared state).
func writeRows(rows *sql.Rows, outPath string, batchSize int) (int, []manifest.Field, error) {
	if batchSize <= 0 {
		batchSize = 10000
	}
	cts, err := rows.ColumnTypes()
	if err != nil {
		return 0, nil, fmt.Errorf("column types: %w", err)
	}
	cols := make([]column, len(cts))
	afields := make([]arrow.Field, len(cts))
	mfields := make([]manifest.Field, len(cts))
	for i, ct := range cts {
		cols[i] = classify(ct)
		afields[i] = arrow.Field{Name: cols[i].name, Type: arrowType(cols[i].kind), Nullable: true}
		mfields[i] = manifest.Field{Name: cols[i].name, Type: cols[i].desc, Nullable: cols[i].null}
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

	// One scan target per column, chosen by kind. Null-aware types so SQL
	// NULL survives to Parquet null.
	targets := make([]any, len(cols))
	for i, c := range cols {
		switch c.kind {
		case kindInt16, kindInt32, kindInt64:
			targets[i] = new(sql.NullInt64)
		case kindFloat32, kindFloat64:
			targets[i] = new(sql.NullFloat64)
		default: // strings, decimals, temporals, binary — textual/byte fidelity
			targets[i] = new(sql.NullString)
		}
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

	for rows.Next() {
		if err := rows.Scan(targets...); err != nil {
			_ = fw.Close()
			return total, mfields, fmt.Errorf("scan row %d: %w", total+1, err)
		}
		for i, c := range cols {
			b := rb.Field(i)
			switch c.kind {
			case kindInt16:
				v := targets[i].(*sql.NullInt64)
				if !v.Valid {
					b.AppendNull()
				} else {
					b.(*array.Int16Builder).Append(int16(v.Int64))
				}
			case kindInt32:
				v := targets[i].(*sql.NullInt64)
				if !v.Valid {
					b.AppendNull()
				} else {
					b.(*array.Int32Builder).Append(int32(v.Int64))
				}
			case kindInt64:
				v := targets[i].(*sql.NullInt64)
				if !v.Valid {
					b.AppendNull()
				} else {
					b.(*array.Int64Builder).Append(v.Int64)
				}
			case kindFloat32:
				v := targets[i].(*sql.NullFloat64)
				if !v.Valid {
					b.AppendNull()
				} else {
					b.(*array.Float32Builder).Append(float32(v.Float64))
				}
			case kindFloat64:
				v := targets[i].(*sql.NullFloat64)
				if !v.Valid {
					b.AppendNull()
				} else {
					b.(*array.Float64Builder).Append(v.Float64)
				}
			case kindBinary:
				v := targets[i].(*sql.NullString)
				if !v.Valid {
					b.AppendNull()
				} else {
					b.(*array.BinaryBuilder).Append([]byte(v.String))
				}
			default: // kindString
				v := targets[i].(*sql.NullString)
				if !v.Valid {
					b.AppendNull()
				} else {
					b.(*array.StringBuilder).Append(v.String)
				}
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
	if err := rows.Err(); err != nil {
		_ = fw.Close()
		return total, mfields, fmt.Errorf("row iteration: %w", err)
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

func arrowType(k colKind) arrow.DataType {
	switch k {
	case kindInt16:
		return arrow.PrimitiveTypes.Int16
	case kindInt32:
		return arrow.PrimitiveTypes.Int32
	case kindInt64:
		return arrow.PrimitiveTypes.Int64
	case kindFloat32:
		return arrow.PrimitiveTypes.Float32
	case kindFloat64:
		return arrow.PrimitiveTypes.Float64
	case kindBinary:
		return arrow.BinaryTypes.Binary
	default:
		return arrow.BinaryTypes.String
	}
}

// classify maps a driver-reported column type to a scan/append kind and a
// manifest descriptor. DatabaseTypeName strings cover DB2's names; the
// default-to-string fallback keeps unknown types lossless.
func classify(ct *sql.ColumnType) column {
	name := ct.Name()
	t := strings.ToUpper(ct.DatabaseTypeName())
	nullable := true
	if n, ok := ct.Nullable(); ok {
		nullable = n
	}
	c := column{name: name, null: nullable, kind: kindString, desc: strings.ToLower(t)}
	switch {
	case t == "SMALLINT":
		c.kind = kindInt16
	case t == "INTEGER" || t == "INT":
		c.kind = kindInt32
	case t == "BIGINT":
		c.kind = kindInt64
	case t == "REAL":
		c.kind = kindFloat32
	case t == "DOUBLE" || t == "FLOAT" || t == "DOUBLE PRECISION":
		c.kind = kindFloat64
	case t == "DECIMAL" || t == "NUMERIC" || t == "DECFLOAT":
		// String for exact textual fidelity — no float rounding, no
		// decimal128 conversion risk. Raw extract preserves; consumers cast.
		c.kind = kindString
		if p, s, ok := ct.DecimalSize(); ok && p > 0 {
			c.desc = fmt.Sprintf("%s(%d,%d)", strings.ToLower(t), p, s)
		}
	case t == "BLOB" || t == "VARBINARY" || t == "BINARY":
		c.kind = kindBinary
	case t == "CHAR" || t == "CHARACTER" || t == "VARCHAR" || t == "CLOB" ||
		t == "GRAPHIC" || t == "VARGRAPHIC" || t == "DBCLOB" || t == "XML":
		c.kind = kindString
		if l, ok := ct.Length(); ok && l > 0 {
			c.desc = fmt.Sprintf("%s(%d)", strings.ToLower(t), l)
		}
	case t == "DATE" || t == "TIME" || t == "TIMESTAMP":
		c.kind = kindString // textual fidelity; no timezone reinterpretation
	}
	return c
}
