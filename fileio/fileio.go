// Package fileio is the file front-end for the batch paths — the parquet and
// avro readers and writers the design's section 5 flow begins and ends with.
//
// # Why this is a separate module, and why it holds no key
//
// Design section 4, in a diagram and in bold prose:
//
//	The process holding k_index should not be the process parsing untrusted
//	binary input. Parquet and Avro decoders are a productive memory-safety
//	attack surface; a parser bug in a process holding the key is a key
//	compromise.
//
// So this code lives in its own module, imported by the tokenize service (which
// holds no key — it talks to the HMAC service over a socket) and by the vault
// service's export path. It never imports core/keys, and nothing here ever sees
// k_index or the DEK. It is deliberately the most-attacked, least-trusted code
// in the system, and it is placed where a bug in it costs a crash, not a key.
//
// # What it supports, and what it refuses
//
// Flat tables of scalar columns — the realistic shape of a tokenization feed.
// One designated column carries the PAN (on the way in) or the token (on the way
// out); every other column passes through untouched. Nested groups, repeated
// fields, lists, maps and decimals are refused with a clear error rather than
// guessed at: a tokenization ETL does not need them, and every type the parser
// accepts is more parser to attack.
//
// # Hardening
//
// Everything here is bounded and defensive, because the input is hostile by
// assumption:
//
//   - Streaming, O(batch) memory — never the whole file at once.
//   - A hard ceiling on any single cell, so a declared-huge string cannot make
//     the process allocate gigabytes.
//   - Parser panics are recovered and returned as errors — a malformed file
//     must not crash the process even though this one holds no key.
//   - No cell value ever appears in an error or a log line. The input cells are
//     PANs; the error says "row 42, column pan", never the number.
package fileio

import (
	"errors"
	"fmt"
	"strings"
)

// MaxCellBytes bounds a single column value. A tokenization feed's PAN column is
// ~20 bytes and passthrough columns are small; anything claiming megabytes is
// either a bug or an attack, and either way is refused before it is allocated.
const MaxCellBytes = 1 << 20 // 1 MiB, generous for any legitimate scalar

// DefaultBatchRows is the streaming batch size when a caller does not set one.
const DefaultBatchRows = 10000

// Format is a supported file encoding.
type Format int

const (
	Unknown Format = iota
	Parquet
	Avro
)

func (f Format) String() string {
	switch f {
	case Parquet:
		return "parquet"
	case Avro:
		return "avro"
	default:
		return "unknown"
	}
}

// DetectFormat picks a format from a filename extension. It is intentionally
// strict: an unrecognised extension is Unknown, not a guess, because guessing
// the decoder for hostile input is exactly the wrong instinct.
func DetectFormat(name string) Format {
	switch {
	case strings.HasSuffix(name, ".parquet"), strings.HasSuffix(name, ".pq"):
		return Parquet
	case strings.HasSuffix(name, ".avro"), strings.HasSuffix(name, ".avsc"):
		return Avro
	default:
		return Unknown
	}
}

// Stats reports what a read or transform did. Row counts only — never content.
type Stats struct {
	Rows    int64
	Batches int64
}

// ColumnReader streams the raw bytes of one designated column from a flat file,
// ignoring every other column. It is the read half of the export path, which
// needs only the token column, and the parser under attack in the security
// tests. A null cell reads as a nil slice.
type ColumnReader interface {
	// Read appends up to max values to dst and returns the extended slice, with
	// io.EOF once the file is exhausted (possibly alongside a final batch).
	Read(dst [][]byte, max int) ([][]byte, error)
	Close() error
}

// BatchFunc maps a batch of key-column values to their replacements, in order.
// For ingest the input is PANs and the output is token strings; the returned
// slice must be exactly as long as the input. batchIdx is a monotonic index
// used as the tokenizer's batch id.
type BatchFunc func(batchIdx int64, vals [][]byte) ([]string, error)

// Errors a caller may want to distinguish. Everything malformed maps to
// ErrMalformed so a handler can answer 400, not 500 — the same discipline the
// token parser follows after the internal pentest.
var (
	// ErrMalformed marks any input the decoder rejected: truncated, corrupt,
	// wrong magic, an oversized cell, or a schema this package does not accept.
	ErrMalformed = errors.New("fileio: malformed or unsupported input")

	// ErrColumnMissing means the designated PAN/token column is not in the file.
	ErrColumnMissing = errors.New("fileio: designated column not found")

	// ErrColumnType means the designated column exists but is not a string or
	// byte column, so it cannot hold a PAN or a token.
	ErrColumnType = errors.New("fileio: designated column is not a string/bytes type")
)

// malformed wraps a decoder error as ErrMalformed without carrying any cell
// content. The wrapped detail is the library's structural message (offsets,
// type names) — never a value we read.
func malformed(what string, err error) error {
	if err == nil {
		return fmt.Errorf("%w: %s", ErrMalformed, what)
	}
	return fmt.Errorf("%w: %s: %v", ErrMalformed, what, err)
}
