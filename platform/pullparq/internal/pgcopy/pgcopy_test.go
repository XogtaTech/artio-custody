package pgcopy

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func encNumeric(nd, weight int16, sign uint16, dscale int16, digits []uint16) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.BigEndian, nd)
	binary.Write(&b, binary.BigEndian, weight)
	binary.Write(&b, binary.BigEndian, sign)
	binary.Write(&b, binary.BigEndian, dscale)
	for _, d := range digits {
		binary.Write(&b, binary.BigEndian, d)
	}
	return b.Bytes()
}

// Claim-amount vectors — identical to the Python flow suite's T5.
func TestDecodeNumericClaimAmounts(t *testing.T) {
	cases := []struct {
		raw  []byte
		want string
	}{
		{encNumeric(2, 0, 0x0000, 2, []uint16{1234, 5600}), "1234.56"},
		{encNumeric(1, 0, 0x0000, 2, []uint16{1}), "1.00"},
		{encNumeric(2, 0, 0x4000, 2, []uint16{99, 9900}), "-99.99"},
		{encNumeric(1, -1, 0x0000, 2, []uint16{100}), "0.01"},
		{encNumeric(3, 1, 0x0000, 2, []uint16{1, 2345, 6700}), "12345.67"},
		{encNumeric(0, 0, 0x0000, 0, nil), "0"},
		{encNumeric(0, 0, 0xC000, 0, nil), "NaN"},
	}
	for i, c := range cases {
		got, err := decodeNumeric(c.raw)
		if err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if got != c.want {
			t.Fatalf("case %d: got %q want %q", i, got, c.want)
		}
	}
}

func TestReadHeaderSignature(t *testing.T) {
	var b bytes.Buffer
	b.Write([]byte("PGCOPY\n\xff\r\n\x00"))
	binary.Write(&b, binary.BigEndian, int32(0)) // flags
	binary.Write(&b, binary.BigEndian, int32(0)) // ext len
	if err := readHeader(&b); err != nil {
		t.Fatalf("valid header rejected: %v", err)
	}
	bad := bytes.NewBufferString("NOTACOPYSTREAMXXXX")
	if err := readHeader(bad); err == nil {
		t.Fatal("bad signature accepted")
	}
}
