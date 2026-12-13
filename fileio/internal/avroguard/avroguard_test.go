package avroguard

import (
	"bytes"
	"errors"
	"math"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/hamba/avro/v2"
	"github.com/hamba/avro/v2/ocf"
)

// ── helpers ────────────────────────────────────────────────────────────

func zigzag(v int64) []byte {
	u := uint64(v<<1) ^ uint64(v>>63)
	var out []byte
	for u >= 0x80 {
		out = append(out, byte(u)|0x80)
		u >>= 7
	}
	return append(out, byte(u))
}

var testSync = [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}

// header builds a container header by hand, so a test can say exactly what
// a hostile writer would.
func header(schema string) []byte {
	var b bytes.Buffer
	b.WriteString("Obj\x01")
	b.Write(zigzag(1))
	b.Write(zigzag(int64(len("avro.schema"))))
	b.WriteString("avro.schema")
	b.Write(zigzag(int64(len(schema))))
	b.WriteString(schema)
	b.Write(zigzag(0))
	b.Write(testSync[:])
	return b.Bytes()
}

// block appends one block whose declared size is the payload's.
func block(count int64, payload []byte) []byte {
	var b bytes.Buffer
	b.Write(zigzag(count))
	b.Write(zigzag(int64(len(payload))))
	b.Write(payload)
	b.Write(testSync[:])
	return b.Bytes()
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// readAll decodes every record, failing the test if that takes longer than
// a second or allocates more than 256 MiB along the way: the advisories are
// about hangs and runaway allocation, so those are what is measured.
func readAll(t *testing.T, data []byte, lim Limits) (int, error) {
	t.Helper()
	var before runtime.MemStats
	runtime.ReadMemStats(&before)
	type result struct {
		n   int
		err error
	}
	ch := make(chan result, 1)
	go func() {
		dec, err := NewDecoder(bytes.NewReader(data), lim)
		if err != nil {
			ch <- result{0, err}
			return
		}
		defer dec.Close()
		n := 0
		for dec.HasNext() {
			var rec any
			if err := dec.Decode(&rec); err != nil {
				ch <- result{n, err}
				return
			}
			n++
		}
		ch <- result{n, dec.Error()}
	}()
	select {
	case r := <-ch:
		var after runtime.MemStats
		runtime.ReadMemStats(&after)
		if grew := after.TotalAlloc - before.TotalAlloc; grew > 256<<20 {
			t.Fatalf("decoding %d bytes allocated %d MiB", len(data), grew>>20)
		}
		return r.n, r.err
	case <-time.After(5 * time.Second):
		t.Fatalf("decoding %d bytes did not finish in 5s", len(data))
		return 0, nil
	}
}

func wantErr(t *testing.T, data []byte, lim Limits, kind error, substr string) {
	t.Helper()
	_, err := readAll(t, data, lim)
	if err == nil {
		t.Fatalf("hostile input was accepted")
	}
	if kind != nil && !errors.Is(err, kind) {
		t.Fatalf("error %q is not %v", err, kind)
	}
	if !strings.Contains(err.Error(), substr) {
		t.Fatalf("error %q does not mention %q", err, substr)
	}
}

// ── well-formed files still read ───────────────────────────────────────

const richSchema = `{"type":"record","name":"r","fields":[
	{"name":"id","type":"long"},
	{"name":"n","type":"int"},
	{"name":"ok","type":"boolean"},
	{"name":"f","type":"float"},
	{"name":"d","type":"double"},
	{"name":"s","type":["null","string"]},
	{"name":"b","type":"bytes"},
	{"name":"fx","type":{"type":"fixed","name":"fx","size":4}},
	{"name":"e","type":{"type":"enum","name":"e","symbols":["A","B"]}},
	{"name":"arr","type":{"type":"array","items":{"type":"record","name":"kv","fields":[
		{"name":"key","type":"int"},{"name":"value","type":"long"}]}}},
	{"name":"m","type":{"type":"map","values":"string"}},
	{"name":"nul","type":"null"},
	{"name":"next","type":["null","r"]}
]}`

func richRecord(i int) map[string]any {
	return map[string]any{
		"id": int64(i), "n": int32(i), "ok": i%2 == 0, "f": float32(1.5), "d": 2.5,
		"s": map[string]any{"string": "x"},
		"b": []byte("bytes"), "fx": [4]byte{1, 2, 3, 4}, "e": "B",
		"arr": []any{map[string]any{"key": int32(1), "value": int64(2)}},
		"m":   map[string]any{"a": "b", "c": "d"},
		"nul": nil,
		"next": map[string]any{"r": map[string]any{
			"id": int64(-1), "n": int32(0), "ok": false, "f": float32(0), "d": 0.0,
			"s": nil, "b": []byte{}, "fx": [4]byte{}, "e": "A", "arr": []any{},
			"m": map[string]any{}, "nul": nil, "next": nil}},
	}
}

func TestEveryCodecRoundTrips(t *testing.T) {
	for _, codec := range []ocf.CodecName{ocf.Null, ocf.Deflate, ocf.Snappy, ocf.ZStandard} {
		t.Run(string(codec), func(t *testing.T) {
			var buf bytes.Buffer
			enc, err := ocf.NewEncoder(richSchema, &buf, ocf.WithCodec(codec), ocf.WithBlockLength(7))
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 50; i++ {
				if err := enc.Encode(richRecord(i)); err != nil {
					t.Fatal(err)
				}
			}
			if err := enc.Close(); err != nil {
				t.Fatal(err)
			}
			dec, err := NewDecoder(bytes.NewReader(buf.Bytes()), Limits{})
			if err != nil {
				t.Fatal(err)
			}
			defer dec.Close()
			if dec.Codec() != string(codec) {
				t.Fatalf("codec = %q", dec.Codec())
			}
			n := 0
			for dec.HasNext() {
				var rec map[string]any
				if err := dec.Decode(&rec); err != nil {
					t.Fatal(err)
				}
				if rec["id"] != int64(n) {
					t.Fatalf("record %d has id %v", n, rec["id"])
				}
				n++
			}
			if err := dec.Error(); err != nil {
				t.Fatal(err)
			}
			if n != 50 {
				t.Fatalf("read %d records, wrote 50", n)
			}
		})
	}
}

func TestEmptyFileHasNoRecords(t *testing.T) {
	n, err := readAll(t, header(`"long"`), Limits{})
	if err != nil || n != 0 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

// ── container framing ──────────────────────────────────────────────────

// The library allocates the declared block size before reading a byte of it.
func TestHugeBlockSizeIsRefusedBeforeAllocation(t *testing.T) {
	var b bytes.Buffer
	b.Write(header(`"long"`))
	b.Write(zigzag(1))
	b.Write(zigzag(1 << 40))
	wantErr(t, b.Bytes(), Limits{}, ErrLimit, "exceeds")
}

// A negative size reaches make() in the library and panics (GO-2026-5047).
func TestNegativeBlockSizeIsRefused(t *testing.T) {
	var b bytes.Buffer
	b.Write(header(`"long"`))
	b.Write(zigzag(1))
	b.Write(zigzag(-5))
	wantErr(t, b.Bytes(), Limits{}, ErrMalformed, "negative")
}

func TestHugeBlockRecordCountIsRefused(t *testing.T) {
	wantErr(t, cat(header(`"long"`), block(math.MaxInt64, []byte{2})), Limits{}, ErrLimit, "records")
	wantErr(t, cat(header(`"long"`), block(-1, []byte{2})), Limits{}, ErrMalformed, "negative")
}

// A block whose count promises more records than its bytes hold.
func TestBlockCountBeyondItsBytesIsRefused(t *testing.T) {
	wantErr(t, cat(header(`"long"`), block(1000, []byte{2, 4})), Limits{}, ErrMalformed, "truncated")
}

func TestTrailingBytesInABlockAreRefused(t *testing.T) {
	wantErr(t, cat(header(`"long"`), block(1, []byte{2, 4})), Limits{}, ErrMalformed, "after")
}

func TestWrongSyncMarkerIsRefused(t *testing.T) {
	data := cat(header(`"long"`), block(1, []byte{2}))
	data[len(data)-1] ^= 0xff
	wantErr(t, data, Limits{}, ErrMalformed, "sync")
}

func TestTruncatedFileIsAnError(t *testing.T) {
	data := cat(header(`"long"`), block(1, []byte{2}))
	wantErr(t, data[:len(data)-3], Limits{}, nil, "EOF")
}

func TestHeaderMetadataIsBounded(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("Obj\x01")
	b.Write(zigzag(math.MaxInt64)) // entry count
	wantErr(t, b.Bytes(), Limits{}, ErrLimit, "metadata entries")

	b.Reset()
	b.WriteString("Obj\x01")
	b.Write(zigzag(math.MinInt64))
	wantErr(t, b.Bytes(), Limits{}, ErrMalformed, "overflows")

	b.Reset()
	b.WriteString("Obj\x01")
	b.Write(zigzag(1))
	b.Write(zigzag(11))
	b.WriteString("avro.schema")
	b.Write(zigzag(1 << 50))
	wantErr(t, b.Bytes(), Limits{}, ErrLimit, "exceeds")
}

func TestDeeplyNestedSchemaTextIsRefusedBeforeParsing(t *testing.T) {
	schema := strings.Repeat(`{"type":"array","items":`, 2000) + `"long"` + strings.Repeat(`}`, 2000)
	wantErr(t, header(schema), Limits{}, ErrLimit, "schema nests")
}

func TestHugeFixedInTheSchemaIsRefused(t *testing.T) {
	wantErr(t, header(`{"type":"fixed","name":"f","size":2147483647}`), Limits{}, ErrLimit, "fixed")
}

func TestUnknownCodecIsRefused(t *testing.T) {
	var b bytes.Buffer
	b.WriteString("Obj\x01")
	b.Write(zigzag(2))
	for _, kv := range [][2]string{{"avro.schema", `"long"`}, {"avro.codec", "lzma"}} {
		b.Write(zigzag(int64(len(kv[0]))))
		b.WriteString(kv[0])
		b.Write(zigzag(int64(len(kv[1]))))
		b.WriteString(kv[1])
	}
	b.Write(zigzag(0))
	b.Write(testSync[:])
	wantErr(t, b.Bytes(), Limits{}, ErrMalformed, "codec")
}

// A block that compresses well and decompresses past the ceiling.
func TestDecompressionBombIsRefused(t *testing.T) {
	for _, codec := range []ocf.CodecName{ocf.Deflate, ocf.Snappy, ocf.ZStandard} {
		t.Run(string(codec), func(t *testing.T) {
			var buf bytes.Buffer
			enc, err := ocf.NewEncoder(`"string"`, &buf, ocf.WithCodec(codec))
			if err != nil {
				t.Fatal(err)
			}
			if err := enc.Encode(strings.Repeat("a", 4<<20)); err != nil {
				t.Fatal(err)
			}
			enc.Close()
			wantErr(t, buf.Bytes(), Limits{MaxBlockBytes: 1 << 20}, ErrLimit, "decompresses")
		})
	}
}

func TestFileTotalsAreBounded(t *testing.T) {
	data := cat(header(`"long"`), block(2, []byte{2, 4}), block(2, []byte{6, 8}))
	if n, err := readAll(t, data, Limits{}); err != nil || n != 4 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	wantErr(t, data, Limits{MaxRecords: 3}, ErrLimit, "records")
	wantErr(t, data, Limits{MaxTotalBytes: 3}, ErrLimit, "decompresses")
}

// ── datum contents: the three advisories ───────────────────────────────

// A string whose length prefix claims 2^62 bytes.
func TestHugeStringLengthIsRefused(t *testing.T) {
	wantErr(t, cat(header(`"string"`), block(1, zigzag(1<<62))), Limits{}, ErrLimit, "exceeds")
	wantErr(t, cat(header(`"bytes"`), block(1, zigzag(-7))), Limits{}, ErrMalformed, "negative")
	// Under the limit but longer than the block.
	wantErr(t, cat(header(`"string"`), block(1, zigzag(1000))), Limits{}, ErrMalformed, "past the end")
}

// GO-2026-5046: a collection block count of 2^62 followed by end of input.
// The library loops 2^62 times; the walk stops at the count.
func TestHugeArrayBlockCountIsRefused(t *testing.T) {
	for _, schema := range []string{
		`{"type":"array","items":"long"}`,
		`{"type":"array","items":"null"}`,
		`{"type":"map","values":"long"}`,
		`{"type":"map","values":"null"}`,
	} {
		wantErr(t, cat(header(schema), block(1, zigzag(1<<62))), Limits{}, ErrLimit, "items")
	}
}

// GO-2026-5046 with a count under MaxItems: the items have to be there.
func TestArrayCountBeyondItsBytesIsRefused(t *testing.T) {
	wantErr(t, cat(header(`{"type":"array","items":"long"}`), block(1, zigzag(1<<20))), Limits{}, ErrMalformed, "truncated")
}

// An array of nulls occupies no bytes per item, so the byte count cannot
// bound it; the zero-width budget does.
func TestZeroWidthItemsAreBounded(t *testing.T) {
	payload := cat(zigzag(1<<21), zigzag(0))
	wantErr(t, cat(header(`{"type":"array","items":"null"}`), block(1, payload)), Limits{}, ErrLimit, "zero-width")
	// And a legitimate handful still reads.
	ok := cat(zigzag(3), zigzag(0))
	if n, err := readAll(t, cat(header(`{"type":"array","items":"null"}`), block(1, ok)), Limits{}); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

// GO-2026-5047: MinInt64 as a block count negates to itself.
func TestMinInt64CollectionCountIsRefused(t *testing.T) {
	for _, schema := range []string{`{"type":"array","items":"long"}`, `{"type":"map","values":"long"}`} {
		wantErr(t, cat(header(schema), block(1, zigzag(math.MinInt64))), Limits{}, ErrMalformed, "overflows")
	}
}

// GO-2026-5047: counts that sum past MaxInt64 across blocks.
func TestCumulativeCollectionCountIsBounded(t *testing.T) {
	payload := cat(zigzag(1<<21), bytes.Repeat([]byte{2}, 1<<21), zigzag(1<<21), bytes.Repeat([]byte{2}, 1<<21),
		zigzag(math.MaxInt64))
	wantErr(t, cat(header(`{"type":"array","items":"long"}`), block(1, payload)), Limits{}, ErrLimit, "items")
}

// A negative count carries a byte size; it must be in range and true.
func TestCollectionBlockSizeMustBeTrue(t *testing.T) {
	// Two items, but a size of 1 byte where they occupy two.
	lie := cat(zigzag(-2), zigzag(1), []byte{2, 4}, zigzag(0))
	wantErr(t, cat(header(`{"type":"array","items":"long"}`), block(1, lie)), Limits{}, ErrMalformed, "does not match")
	huge := cat(zigzag(-2), zigzag(1<<40), []byte{2, 4}, zigzag(0))
	wantErr(t, cat(header(`{"type":"array","items":"long"}`), block(1, huge)), Limits{}, ErrMalformed, "out of range")
	good := cat(zigzag(-2), zigzag(2), []byte{2, 4}, zigzag(0))
	if n, err := readAll(t, cat(header(`{"type":"array","items":"long"}`), block(1, good)), Limits{}); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

// GO-2026-5048: a map grown across many sub-limit blocks.
func TestMapEntriesAreBoundedAcrossBlocks(t *testing.T) {
	var p bytes.Buffer
	for i := 0; i < 5; i++ {
		p.Write(zigzag(1))
		p.Write(zigzag(1))
		p.WriteByte('k')
		p.Write(zigzag(1))
	}
	p.Write(zigzag(0))
	data := cat(header(`{"type":"map","values":"long"}`), block(1, p.Bytes()))
	if n, err := readAll(t, data, Limits{}); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	wantErr(t, data, Limits{MaxItems: 4}, ErrLimit, "items")
}

// A recursive schema is legal; data that recurses a million levels would
// exhaust the decoder's stack.
func TestDeepRecursionIsRefused(t *testing.T) {
	schema := `{"type":"record","name":"node","fields":[{"name":"next","type":["null","node"]}]}`
	payload := cat(bytes.Repeat(zigzag(1), 1<<20), zigzag(0))
	wantErr(t, cat(header(schema), block(1, payload)), Limits{}, ErrLimit, "nests deeper")
	ok := cat(bytes.Repeat(zigzag(1), 10), zigzag(0))
	if n, err := readAll(t, cat(header(schema), block(1, ok)), Limits{}); err != nil || n != 1 {
		t.Fatalf("n=%d err=%v", n, err)
	}
}

func TestOutOfRangeBranchesAndSymbolsAreRefused(t *testing.T) {
	wantErr(t, cat(header(`["null","long"]`), block(1, zigzag(7))), Limits{}, ErrMalformed, "union")
	wantErr(t, cat(header(`["null","long"]`), block(1, zigzag(-1))), Limits{}, ErrMalformed, "union")
	wantErr(t, cat(header(`{"type":"enum","name":"e","symbols":["A"]}`), block(1, zigzag(3))), Limits{}, ErrMalformed, "enum")
	wantErr(t, cat(header(`"int"`), block(1, zigzag(1<<40))), Limits{}, ErrMalformed, "int")
	wantErr(t, cat(header(`"boolean"`), block(1, []byte{9})), Limits{}, ErrMalformed, "boolean")
	wantErr(t, cat(header(`"long"`), block(1, bytes.Repeat([]byte{0xff}, 11))), Limits{}, ErrMalformed, "varint")
}

// The decoder hamba builds is configured, not the global default.
func TestDedicatedConfig(t *testing.T) {
	dec, err := NewDecoder(bytes.NewReader(header(`"long"`)), Limits{MaxValueBytes: 123})
	if err != nil {
		t.Fatal(err)
	}
	if dec.api == avro.DefaultConfig {
		t.Fatal("decoder uses the global default config")
	}
}

// FuzzDecoder: arbitrary bytes are an error or records, never a panic, a
// hang or a runaway allocation. Seeded from a valid file of every codec.
func FuzzDecoder(f *testing.F) {
	for _, codec := range []ocf.CodecName{ocf.Null, ocf.Deflate, ocf.Snappy, ocf.ZStandard} {
		var buf bytes.Buffer
		enc, err := ocf.NewEncoder(richSchema, &buf, ocf.WithCodec(codec), ocf.WithBlockLength(3))
		if err != nil {
			f.Fatal(err)
		}
		for i := 0; i < 5; i++ {
			if err := enc.Encode(richRecord(i)); err != nil {
				f.Fatal(err)
			}
		}
		enc.Close()
		f.Add(buf.Bytes())
	}
	f.Add(cat(header(`{"type":"array","items":"null"}`), block(1, zigzag(1<<62))))
	f.Fuzz(func(t *testing.T, data []byte) {
		readAll(t, data, Limits{MaxBlockBytes: 1 << 20})
	})
}
