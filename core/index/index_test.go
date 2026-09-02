package index

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"testing"

	"github.com/xogtatech/snook-custody/core/keys"
)

func testHasher(t *testing.T, seed byte, version int) *Hasher {
	t.Helper()
	ring, err := keys.NewRing(keys.PurposeIndex, false)
	if err != nil {
		t.Fatal(err)
	}
	material := make([]byte, keys.Size)
	for i := range material {
		material[i] = seed + byte(i)
	}
	k, err := ring.Load(keys.PurposeIndex, version, material)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { k.Destroy() })

	h, err := NewHasher(k)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// pan_hmac must be HMAC-SHA256 truncated to 96 bits and nothing else — a
// different construction would silently produce a different index that no
// longer matches five years of stored mappings.
func TestMatchesStdlibHMACTruncated(t *testing.T) {
	material := make([]byte, keys.Size)
	for i := range material {
		material[i] = byte(i + 1)
	}

	ring, err := keys.NewRing(keys.PurposeIndex, false)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ring.Load(keys.PurposeIndex, 1, bytes.Clone(material))
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()

	h, err := NewHasher(k)
	if err != nil {
		t.Fatal(err)
	}

	pan := []byte("4111111111111111")
	mac := hmac.New(sha256.New, material)
	mac.Write(pan)
	want := mac.Sum(nil)[:Len]

	if got := h.Sum(pan); !bytes.Equal(got[:], want) {
		t.Errorf("Sum = %x, want %x", got, want)
	}
}

// The first invariant in the appendix: the same PAN always yields the same
// value, across restarts and across Hasher instances.
func TestDeterministic(t *testing.T) {
	pan := []byte("4111111111111111")
	first := testHasher(t, 1, 1).Sum(pan)

	for i := 0; i < 5; i++ {
		if got := testHasher(t, 1, 1).Sum(pan); got != first {
			t.Fatalf("instance %d gave %v, want %v", i, got, first)
		}
	}
}

// Section 10: there is no path from a v1 value to a v2 value. The only input
// that produces the v2 value is the PAN itself, which is why rotation is a full
// recompute from the vault rather than a swap.
func TestDifferentKeysGiveDifferentValues(t *testing.T) {
	pan := []byte("4111111111111111")
	v1 := testHasher(t, 1, 1).Sum(pan)
	v2 := testHasher(t, 99, 2).Sum(pan)

	if v1 == v2 {
		t.Fatal("k1 and k2 produced the same pan_hmac")
	}
}

func TestDistinctPANsGiveDistinctValues(t *testing.T) {
	h := testHasher(t, 1, 1)
	seen := make(map[Key][]byte, 2000)
	pan := make([]byte, 16)
	copy(pan, "4111111111110000")

	for i := 0; i < 2000; i++ {
		binary.BigEndian.PutUint32(pan[12:], 0)
		for j, d := range []byte{
			byte('0' + i/1000%10), byte('0' + i/100%10),
			byte('0' + i/10%10), byte('0' + i%10),
		} {
			pan[12+j] = d
		}
		k := h.Sum(pan)
		if prev, dup := seen[k]; dup {
			t.Fatalf("collision between %q and %q at %v", prev, pan, k)
		}
		seen[k] = bytes.Clone(pan)
	}
}

func TestHasherVersionIsCarried(t *testing.T) {
	h := testHasher(t, 1, 4)
	if h.Version() != 4 {
		t.Errorf("Version = %d, want 4", h.Version())
	}
	if h.Clone().Version() != 4 {
		t.Errorf("Clone lost the version")
	}
}

func TestCloneAgreesWithOriginal(t *testing.T) {
	h := testHasher(t, 1, 1)
	c := h.Clone()
	pan := []byte("5555555555554444")
	if h.Sum(pan) != c.Sum(pan) {
		t.Error("clone disagrees with original")
	}
}

// The capability split, from the other side: a DEK cannot become a Hasher.
func TestNewHasherRejectsDEK(t *testing.T) {
	ring, err := keys.NewRing(keys.PurposeDEK, false)
	if err != nil {
		t.Fatal(err)
	}
	material := make([]byte, keys.Size)
	material[0] = 1
	k, err := ring.Load(keys.PurposeDEK, 1, material)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()

	if _, err := NewHasher(k); err == nil {
		t.Error("NewHasher accepted a DEK")
	}
}

func TestSumBatch(t *testing.T) {
	h := testHasher(t, 1, 1)
	pans := [][]byte{
		[]byte("4111111111111111"),
		[]byte("5555555555554444"),
		[]byte("378282246310005"),
	}

	got := make([]Key, len(pans))
	if err := h.SumBatch(got, pans); err != nil {
		t.Fatal(err)
	}
	for i, p := range pans {
		if want := h.Sum(p); got[i] != want {
			t.Errorf("batch[%d] = %v, want %v", i, got[i], want)
		}
	}

	if err := h.SumBatch(make([]Key, 2), pans); err == nil {
		t.Error("SumBatch accepted mismatched lengths")
	}
}

func TestCompareMatchesBytewiseOrder(t *testing.T) {
	cases := [][2]Key{
		{{0}, {1}},
		{{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}, {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}},
		{{1, 0}, {1, 1}},
		{{0xfe}, {0xff}},
	}
	for _, c := range cases {
		if got, want := c[0].Compare(c[1]), bytes.Compare(c[0][:], c[1][:]); got != want {
			t.Errorf("Compare(%v, %v) = %d, want %d", c[0], c[1], got, want)
		}
		if got := c[0].Compare(c[0]); got != 0 {
			t.Errorf("Compare(k, k) = %d, want 0", got)
		}
	}
}

// Shard routing and Postgres range partitioning must agree exactly, or a worker
// sorts its slice for one boundary and writes across two partitions. This
// checks the two functions against each other rather than against a restatement
// of the same arithmetic.
func TestPartitionBoundsAgreeWithPartition(t *testing.T) {
	for _, n := range []int{2, 3, 7, 32, 64, 100, 4096} {
		for i := 0; i < n; i++ {
			lo := PartitionLowerBound(i, n)
			if got := lo.Partition(n); got != i {
				t.Fatalf("n=%d: PartitionLowerBound(%d) lands in partition %d", n, i, got)
			}
			if i == 0 {
				continue
			}
			// The key immediately below the bound must fall in i-1, which is
			// what makes the ranges contiguous with no gap and no overlap.
			below := lo
			dec(&below)
			if got := below.Partition(n); got != i-1 {
				t.Fatalf("n=%d: key below bound %d lands in partition %d, want %d",
					n, i, got, i-1)
			}
		}
	}
}

func TestPartitionCoversFullRange(t *testing.T) {
	var lowest, highest Key
	for i := range highest {
		highest[i] = 0xff
	}
	for _, n := range []int{1, 2, 32, 64} {
		if got := lowest.Partition(n); got != 0 {
			t.Errorf("n=%d: all-zero key in partition %d, want 0", n, got)
		}
		if got := highest.Partition(n); got != n-1 {
			t.Errorf("n=%d: all-ones key in partition %d, want %d", n, got, n-1)
		}
	}
}

// Uniform partitioning is what makes "one worker per hash range" balanced.
// HMAC output is uniform by construction, so the only thing under test is that
// the mapping does not skew it.
func TestPartitionIsBalanced(t *testing.T) {
	const n = 64
	h := testHasher(t, 1, 1)
	counts := make([]int, n)

	pan := []byte("4000000000000000")
	for i := 0; i < 64000; i++ {
		for j, d := range []byte{
			byte('0' + i/10000%10), byte('0' + i/1000%10), byte('0' + i/100%10),
			byte('0' + i/10%10), byte('0' + i%10),
		} {
			pan[11+j] = d
		}
		counts[h.Sum(pan).Partition(n)]++
	}

	expected := 64000.0 / n
	for i, c := range counts {
		if dev := math.Abs(float64(c)-expected) / expected; dev > 0.25 {
			t.Errorf("partition %d holds %d rows, %.0f%% off an even %.0f",
				i, c, dev*100, expected)
		}
	}
}

func dec(k *Key) {
	for i := len(k) - 1; i >= 0; i-- {
		if k[i] > 0 {
			k[i]--
			return
		}
		k[i] = 0xff
	}
}

func BenchmarkSum(b *testing.B) {
	ring, _ := keys.NewRing(keys.PurposeIndex, false)
	material := make([]byte, keys.Size)
	material[0] = 1
	k, err := ring.Load(keys.PurposeIndex, 1, material)
	if err != nil {
		b.Fatal(err)
	}
	defer k.Destroy()
	h, err := NewHasher(k)
	if err != nil {
		b.Fatal(err)
	}

	pan := []byte("4111111111111111")
	var out Key
	b.ReportAllocs()
	for b.Loop() {
		h.SumInto(&out, pan)
	}
}
