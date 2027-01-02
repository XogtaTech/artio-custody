package pan

import (
	"bytes"
	"testing"
)

// FuzzUnpack feeds arbitrary bytes to what reads a card number from its packed form. It is refused, or it is the one
// packed form of that number.
func FuzzUnpack(f *testing.F) {
	var p [PackedLen]byte
	for _, n := range []string{"400000000002", "4111111111111111", "4111111111111111110"} {
		if err := Pack(&p, []byte(n)); err != nil {
			f.Fatal(err)
		}
		f.Add(bytes.Clone(p[:]))
	}
	f.Add(bytes.Repeat([]byte{0xff}, PackedLen))
	f.Fuzz(func(t *testing.T, b []byte) {
		var in, again [PackedLen]byte
		if len(b) != PackedLen {
			return
		}
		copy(in[:], b)
		got, err := Unpack([]byte("kept"), &in)
		if !bytes.HasPrefix(got, []byte("kept")) || err != nil && len(got) != 4 {
			t.Fatalf("the buffer is %q (%v)", got, err)
		}
		if err != nil {
			return
		}
		if err := Pack(&again, got[4:]); err != nil || again != in {
			t.Fatalf("%x is read as %q, which is packed as %x (%v)", in, got[4:], again, err)
		}
	})
}
