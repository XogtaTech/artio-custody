package hmacwire

import (
	"bytes"
	"testing"

	"github.com/xogtatech/artio-custody/core/index"
	"github.com/xogtatech/artio-custody/core/pan"
)

// FuzzRequest feeds arbitrary bytes to what hmacsvc, which holds k_index, reads from its socket. A frame is refused, and
// never panics; and one that is taken has card numbers alone, and no byte that the service would not see.
func FuzzRequest(f *testing.F) {
	good, err := EncodeRequest(nil, [][]byte{[]byte("4111111111111111"), []byte("400000000002")}, 1, 2)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(good)
	f.Add(good[:len(good)-1])
	f.Add(good[:requestHeaderLen])
	f.Add(append([]byte("HMQ1"), 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0))
	f.Fuzz(func(t *testing.T, b []byte) {
		count, herr := RequestCount(b)
		pans, keyA, keyB, err := DecodeRequest(b, nil)
		if err != nil {
			return
		}
		if herr != nil || count != len(pans) || RequestSize(count) != len(b) {
			t.Fatalf("the head says %d (%v), and there are %d in %d bytes", count, herr, len(pans), len(b))
		}
		for i, p := range pans {
			if err := pan.ValidateFormat(p); err != nil {
				t.Fatalf("slot %d: %v", i, err)
			}
		}
		again, err := EncodeRequest(nil, pans, keyA, keyB)
		if err != nil {
			t.Fatal(err)
		}
		// What lies behind a shorter number in its slot is not looked at, and is all that may differ.
		for i, p := range pans {
			clear(b[requestHeaderLen+i*SlotLen+1+len(p) : requestHeaderLen+(i+1)*SlotLen])
		}
		if !bytes.Equal(again, b) {
			t.Fatal("what was read is not what was sent")
		}
	})
}

// FuzzResponse is the same for what the tokenize service reads from hmacsvc.
func FuzzResponse(f *testing.F) {
	f.Add(EncodeResponse(nil, StatusOK, 1, 2, []index.Key{{1}, {2}}, []index.Key{{3}, {4}}))
	f.Add(EncodeResponse(nil, StatusInvalidPAN, 0, 0))
	f.Add(append([]byte("HMR2"), bytes.Repeat([]byte{0xff}, 16)...))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, count, blocks, err := DecodeResponseHeader(b)
		if err != nil {
			return
		}
		if count < 0 || count > MaxBatch || blocks < 0 || blocks > MaxKeyVersions {
			t.Fatalf("%d keys in %d blocks", count, blocks)
		}
		ResponseVersions(b)
		keys := make([]index.Key, count)
		if err := DecodeKeys(keys, b[responseHeaderLen:]); (err == nil) != (len(b)-responseHeaderLen == count*index.Len) {
			t.Fatalf("%d bytes for %d keys: %v", len(b)-responseHeaderLen, count, err)
		}
	})
}
